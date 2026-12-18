package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/acl"
	"github.com/Aloeidae/ton-mesh/pkg/types"
)

func TestQUICTransportWithHybridPQCHandshake(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, cliPriv, _ := ed25519.GenerateKey(rand.Reader)
	var meshID [32]byte
	meshID[0] = 0x77

	ln, err := ListenQUIC("127.0.0.1:0", srvPriv)
	if err != nil {
		t.Fatalf("ListenQUIC: %v", err)
	}
	defer ln.Close(ctx)

	srvErr := make(chan error, 1)
	go func() {
		sConn, qconn, err := ln.AcceptStream(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		defer qconn.Close()
		defer sConn.Close()

		res, err := ServerHandshakePQC(ctx, sConn, srvPriv, meshID, nil, 5*time.Second)
		if err != nil {
			srvErr <- err
			return
		}
		buf := make([]byte, 64)
		n, err := res.Conn.Read(buf)
		if err != nil {
			srvErr <- err
			return
		}
		_, err = res.Conn.Write(append([]byte("quic-ack:"), buf[:n]...))
		srvErr <- err
	}()

	cConn, qconn, ep, err := DialQUICStream(ctx, ln.Addr(), cliPriv)
	if err != nil {
		t.Fatalf("DialQUICStream: %v", err)
	}
	defer ep.Close(ctx)
	defer qconn.Close()
	defer cConn.Close()

	cliRes, err := ClientHandshakePQC(ctx, cConn, cliPriv, meshID, nil, DeriveADNLID(srvPriv.Public().(ed25519.PublicKey)), 5*time.Second)
	if err != nil {
		t.Fatalf("ClientHandshakePQC over QUIC: %v", err)
	}

	if _, err := cliRes.Conn.Write([]byte("hello-quic")); err != nil {
		t.Fatalf("write over QUIC: %v", err)
	}
	reply := make([]byte, 64)
	n, err := cliRes.Conn.Read(reply)
	if err != nil {
		t.Fatalf("read over QUIC: %v", err)
	}
	if !bytes.Equal(reply[:n], []byte("quic-ack:hello-quic")) {
		t.Fatalf("got %q, want quic-ack:hello-quic", string(reply[:n]))
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

func TestNodeQUICTransportPingStreamPQCAndACL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srvPub, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	cliPub, cliPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, intruderPriv, _ := ed25519.GenerateKey(rand.Reader)

	srvID := DeriveADNLID(srvPub)
	cliID := DeriveADNLID(cliPub)
	var meshID [32]byte
	meshID[0] = 0x88

	srvACL := acl.NewStaticACL(acl.WithPeers(&types.PeerInfo{
		ADNLID: cliID,
		Name:   "client.quic.ton",
		Roles:  types.RoleMember,
	}))

	srvNode, err := NewNode(NodeConfig{
		PrivateKey: srvPriv,
		MeshID:     meshID,
		Transport:  TransportQUIC,
		ListenAddr: "127.0.0.1:0",
		ACL:        srvACL,
		EnablePQC:  true,
	})
	if err != nil {
		t.Fatalf("NewNode(server quic): %v", err)
	}
	if err := srvNode.Start(ctx); err != nil {
		t.Fatalf("srvNode.Start: %v", err)
	}
	defer srvNode.Close()

	cliACL := acl.NewStaticACL(acl.WithPeers(&types.PeerInfo{
		ADNLID:    srvID,
		Name:      "server.quic.ton",
		Endpoints: []string{srvNode.ListenAddr()},
		Roles:     types.RoleMember,
	}))
	cliNode, err := NewNode(NodeConfig{
		PrivateKey: cliPriv,
		MeshID:     meshID,
		Transport:  TransportQUIC,
		ACL:        cliACL,
		EnablePQC:  true,
	})
	if err != nil {
		t.Fatalf("NewNode(client quic): %v", err)
	}
	if err := cliNode.Start(ctx); err != nil {
		t.Fatalf("cliNode.Start: %v", err)
	}
	defer cliNode.Close()

	rtt, err := cliNode.Ping(ctx, srvID)
	if err != nil || rtt < 0 {
		t.Fatalf("QUIC Ping failed: rtt=%v err=%v", rtt, err)
	}

	stream, err := cliNode.DialStream(ctx, srvID, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("QUIC DialStream: %v", err)
	}
	defer stream.Close()

	want := []byte("quic-node-yamux-pqc-payload")
	if _, err := stream.Write(want); err != nil {
		t.Fatalf("write stream: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("read stream: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("stream echo = %q, want %q", string(got), string(want))
	}

	// Unauthorized peer must be rejected over QUIC.
	intruderACL := acl.NewStaticACL(acl.WithPeers(&types.PeerInfo{
		ADNLID:    srvID,
		Endpoints: []string{srvNode.ListenAddr()},
		Roles:     types.RoleMember,
	}))
	intruderNode, err := NewNode(NodeConfig{
		PrivateKey:       intruderPriv,
		MeshID:           meshID,
		Transport:        TransportQUIC,
		ACL:              intruderACL,
		EnablePQC:        true,
		HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewNode(intruder): %v", err)
	}
	if err := intruderNode.Start(ctx); err != nil {
		t.Fatalf("intruderNode.Start: %v", err)
	}
	defer intruderNode.Close()

	if _, err := intruderNode.Ping(ctx, srvID); err == nil {
		t.Fatalf("expected unauthorized intruder rejected over QUIC")
	}
}

func TestQUICStreamConnConcurrentDeadlineAndClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, cliPriv, _ := ed25519.GenerateKey(rand.Reader)

	ln, err := ListenQUIC("127.0.0.1:0", srvPriv)
	if err != nil {
		t.Fatalf("ListenQUIC: %v", err)
	}
	defer ln.Close(ctx)

	srvDone := make(chan error, 1)
	go func() {
		sConn, _, err := ln.AcceptStream(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		var initByte [1]byte
		if _, err := io.ReadFull(sConn, initByte[:]); err != nil {
			_ = sConn.Close()
			srvDone <- err
			return
		}
		go func() {
			time.Sleep(50 * time.Millisecond)
			_ = sConn.SetReadDeadline(time.Now())
		}()
		buf := make([]byte, 16)
		_, readErr := sConn.Read(buf)
		_ = sConn.Close()
		srvDone <- readErr
	}()

	cConn, err := DialQUIC(ctx, ln.Addr(), cliPriv)
	if err != nil {
		t.Fatalf("DialQUIC: %v", err)
	}
	defer cConn.Close()
	if _, err := cConn.Write([]byte{0x01}); err != nil {
		t.Fatalf("Write init byte: %v", err)
	}

	start := time.Now()
	if err := <-srvDone; err == nil {
		t.Fatalf("expected blocked QUIC Read to unblock on concurrent SetReadDeadline")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("QUIC Read took too long to unblock: %v", time.Since(start))
	}
}
