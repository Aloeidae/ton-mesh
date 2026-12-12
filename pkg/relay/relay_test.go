package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

func genTestIdentity(t *testing.T) (ed25519.PrivateKey, types.ADNLID) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return priv, deriveADNLID(pub)
}

func TestRelayRegisterAndRejectInvalidSignature(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewServer("127.0.0.1:0")
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start relay server: %v", err)
	}
	defer srv.Close()

	priv, id := genTestIdentity(t)
	client := NewClient(srv.Addr(), priv, id)
	if err := client.Register(ctx); err != nil {
		t.Fatalf("valid registration failed: %v", err)
	}
	defer client.Close()

	if stats := srv.Stats(); stats.RegisteredPeers != 1 {
		t.Fatalf("expected 1 registered peer, got %d", stats.RegisteredPeers)
	}

	privBad, _ := genTestIdentity(t)
	var wrongID types.ADNLID
	wrongID[0] = 0x42
	badClient := NewClient(srv.Addr(), privBad, wrongID)
	defer badClient.Close()
	if err := badClient.Register(ctx); err == nil {
		t.Fatal("expected registration with mismatched ADNL ID to fail")
	}

	conn, err := net.DialTimeout("tcp", srv.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()

	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	id2 := deriveADNLID(pub2)
	ts := time.Now().Unix()
	sig := ed25519.Sign(priv2, registerSignPayload(id2, pub2, ts))
	sig[0] ^= 0xff

	var frame [1 + 32 + 32 + 8 + 64]byte
	frame[0] = MsgRegister
	copy(frame[1:33], id2[:])
	copy(frame[33:65], pub2)
	binary.BigEndian.PutUint64(frame[65:73], uint64(ts))
	copy(frame[73:137], sig)

	if _, err := conn.Write(frame[:]); err != nil {
		t.Fatalf("write invalid REGISTER: %v", err)
	}
	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp[0] != MsgError {
		t.Fatalf("expected MsgError (0x03), got 0x%02x", resp[0])
	}
	errMsg, err := readErrorMsgBody(conn)
	if err != nil {
		t.Fatalf("read error body: %v", err)
	}
	if !strings.Contains(errMsg, "invalid registration signature") {
		t.Fatalf("unexpected error message: %q", errMsg)
	}
}

func TestRelayBidirectionalBridge(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewServer("127.0.0.1:0")
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start relay server: %v", err)
	}
	defer srv.Close()

	privA, idA := genTestIdentity(t)
	privB, idB := genTestIdentity(t)

	clientA := NewClient(srv.Addr(), privA, idA)
	defer clientA.Close()
	clientB := NewClient(srv.Addr(), privB, idB)
	defer clientB.Close()

	if err := clientA.Register(ctx); err != nil {
		t.Fatalf("register A: %v", err)
	}
	if err := clientB.Register(ctx); err != nil {
		t.Fatalf("register B: %v", err)
	}

	acceptErrCh := make(chan error, 1)
	acceptedFromCh := make(chan types.ADNLID, 1)
	go func() {
		conn, srcID, err := clientB.Accept()
		if err != nil {
			acceptErrCh <- err
			return
		}
		defer conn.Close()
		acceptedFromCh <- srcID

		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			acceptErrCh <- err
			return
		}
		reply := append([]byte("pong:"), buf[:n]...)
		if _, err := conn.Write(reply); err != nil {
			acceptErrCh <- err
			return
		}
		acceptErrCh <- nil
	}()

	connA, err := clientA.DialPeer(ctx, idB)
	if err != nil {
		t.Fatalf("DialPeer A->B: %v", err)
	}
	defer connA.Close()

	msg := []byte("hello-over-zero-knowledge-relay")
	if _, err := connA.Write(msg); err != nil {
		t.Fatalf("write A->B: %v", err)
	}

	wantReply := append([]byte("pong:"), msg...)
	gotReply := make([]byte, len(wantReply))
	if _, err := io.ReadFull(connA, gotReply); err != nil {
		t.Fatalf("read B->A: %v", err)
	}
	if !bytes.Equal(gotReply, wantReply) {
		t.Fatalf("got reply %q, want %q", gotReply, wantReply)
	}

	if err := <-acceptErrCh; err != nil {
		t.Fatalf("peer B accept/echo error: %v", err)
	}
	if gotSrc := <-acceptedFromCh; gotSrc != idA {
		t.Fatalf("peer B saw source %s, want %s", gotSrc.ShortHex(), idA.ShortHex())
	}

	connA.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := srv.Stats()
		if st.TotalSessions >= 1 && st.BytesRelayed >= uint64(len(msg)+len(wantReply)) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := srv.Stats()
	t.Fatalf("unexpected relay stats: %+v", st)
}

func TestRelayDialUnregisteredPeerFails(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewServer("127.0.0.1:0")
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start relay server: %v", err)
	}
	defer srv.Close()

	privA, idA := genTestIdentity(t)
	_, missingID := genTestIdentity(t)

	clientA := NewClient(srv.Addr(), privA, idA)
	defer clientA.Close()

	conn, err := clientA.DialPeer(ctx, missingID)
	if err == nil {
		conn.Close()
		t.Fatal("expected DialPeer to unregistered target to fail")
	}
}

type denyAllACL struct{}

func (denyAllACL) IsAuthorized(_ context.Context, _ types.ADNLID) (*types.ACLDecision, error) {
	return &types.ACLDecision{Allowed: false, Reason: "denied"}, nil
}
func (denyAllACL) ListPeers(_ context.Context) ([]*types.PeerInfo, error) { return nil, nil }
func (denyAllACL) Sync(_ context.Context) error                           { return nil }

func TestRelayServerACLGate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srv := NewServer("127.0.0.1:0")
	srv.SetACL(denyAllACL{})
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	defer srv.Close()

	privA, idA := genTestIdentity(t)
	clientA := NewClient(srv.Addr(), privA, idA)
	defer clientA.Close()

	if err := clientA.Register(ctx); err == nil {
		t.Fatal("expected relay ACL to reject unauthorized registration")
	}
}
