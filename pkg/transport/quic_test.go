package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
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
