package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"
)

func TestHybridPQCHandshakeRoundTrip(t *testing.T) {
	_, cliPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	var meshID [32]byte
	meshID[0] = 0x42

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	srvCh := make(chan *HandshakeResult, 1)
	errCh := make(chan error, 1)
	go func() {
		res, err := ServerHandshakePQC(context.Background(), sConn, srvPriv, meshID, nil, 5*time.Second)
		if err != nil {
			errCh <- err
			return
		}
		srvCh <- res
	}()

	cliRes, err := ClientHandshakePQC(context.Background(), cConn, cliPriv, meshID, nil, DeriveADNLID(srvPriv.Public().(ed25519.PublicKey)), 5*time.Second)
	if err != nil {
		t.Fatalf("ClientHandshakePQC: %v", err)
	}

	var srvRes *HandshakeResult
	select {
	case err := <-errCh:
		t.Fatalf("ServerHandshakePQC: %v", err)
	case srvRes = <-srvCh:
	}

	want := []byte("post-quantum-ton-mesh")
	go func() {
		_, _ = cliRes.Conn.Write(want)
	}()

	buf := make([]byte, 64)
	n, err := srvRes.Conn.Read(buf)
	if err != nil {
		t.Fatalf("read decrypted pqc frame: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("got %q, want %q", string(buf[:n]), string(want))
	}
}
