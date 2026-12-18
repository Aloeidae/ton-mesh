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

func TestRelayRegisterReplayRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srv := NewServer("127.0.0.1:0")
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	defer srv.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	id := deriveADNLID(pub)
	ts := time.Now().Unix()

	buildRegFrame := func(timestamp int64) []byte {
		sig := ed25519.Sign(priv, registerSignPayload(id, pub, timestamp))
		var frame [1 + 32 + 32 + 8 + 64]byte
		frame[0] = MsgRegister
		copy(frame[1:33], id[:])
		copy(frame[33:65], pub)
		binary.BigEndian.PutUint64(frame[65:73], uint64(timestamp))
		copy(frame[73:137], sig)
		return frame[:]
	}

	raw := buildRegFrame(ts)

	c1, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	defer c1.Close()
	if _, err := c1.Write(raw); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	var resp [1]byte
	if _, err := io.ReadFull(c1, resp[:]); err != nil || resp[0] != MsgRegisterOK {
		t.Fatalf("expected MsgRegisterOK on first register, got 0x%02x err=%v", resp[0], err)
	}

	c2, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	defer c2.Close()
	if _, err := c2.Write(raw); err != nil {
		t.Fatalf("write replay: %v", err)
	}
	if _, err := io.ReadFull(c2, resp[:]); err != nil || resp[0] != MsgError {
		t.Fatalf("expected MsgError on replayed register, got 0x%02x err=%v", resp[0], err)
	}

	c3, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial 3: %v", err)
	}
	defer c3.Close()
	if _, err := c3.Write(buildRegFrame(ts - 1)); err != nil {
		t.Fatalf("write stale ts: %v", err)
	}
	if _, err := io.ReadFull(c3, resp[:]); err != nil || resp[0] != MsgError {
		t.Fatalf("expected MsgError on non-monotonic timestamp, got 0x%02x err=%v", resp[0], err)
	}
}

func TestRelayConnectRequiresValidSignature(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srv := NewServer("127.0.0.1:0")
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	defer srv.Close()

	privB, idB := genTestIdentity(t)
	clientB := NewClient(srv.Addr(), privB, idB)
	defer clientB.Close()
	if err := clientB.Register(ctx); err != nil {
		t.Fatalf("register B: %v", err)
	}

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	idA := deriveADNLID(pubA)

	sendConnect := func(srcID types.ADNLID, pub ed25519.PublicKey, ts int64, sig []byte) (byte, string) {
		conn, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial connect: %v", err)
		}
		defer conn.Close()
		var frame [1 + 32 + 32 + 32 + 8 + 64]byte
		frame[0] = MsgConnect
		copy(frame[1:33], idB[:])
		copy(frame[33:65], srcID[:])
		copy(frame[65:97], pub)
		binary.BigEndian.PutUint64(frame[97:105], uint64(ts))
		copy(frame[105:169], sig)
		if _, err := conn.Write(frame[:]); err != nil {
			t.Fatalf("write connect: %v", err)
		}
		var resp [1]byte
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			t.Fatalf("read connect resp: %v", err)
		}
		var msg string
		if resp[0] == MsgError {
			msg, _ = readErrorMsgBody(conn)
		}
		return resp[0], msg
	}

	now := time.Now().Unix()
	goodSig := ed25519.Sign(privA, connectSignPayload(idB, idA, pubA, now))

	badSig := append([]byte(nil), goodSig...)
	badSig[0] ^= 0xff
	if code, msg := sendConnect(idA, pubA, now, badSig); code != MsgError || !strings.Contains(msg, "invalid connect signature") {
		t.Fatalf("expected invalid connect signature error, got 0x%02x %q", code, msg)
	}

	var spoofID types.ADNLID
	spoofID[0] = 0x99
	if code, _ := sendConnect(spoofID, pubA, now, goodSig); code != MsgError {
		t.Fatalf("expected MsgError for mismatched source ADNL ID, got 0x%02x", code)
	}

	staleTS := now - maxTimestampSkew - 10
	staleSig := ed25519.Sign(privA, connectSignPayload(idB, idA, pubA, staleTS))
	if code, _ := sendConnect(idA, pubA, staleTS, staleSig); code != MsgError {
		t.Fatalf("expected MsgError for stale connect timestamp, got 0x%02x", code)
	}
}
