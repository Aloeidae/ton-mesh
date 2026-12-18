package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/auth"
	"github.com/Aloeidae/ton-mesh/pkg/types"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	handshakeVersion        byte = 0x01
	handshakeFlagDeviceCert byte = 0x80
	handshakeReject         byte = 0x00
	helloSize                    = 1 + 32 + 32 + 32 + 32 // 129 bytes
	maxHandshakeErrLen           = 512
)

var (
	ErrMeshIDMismatch      = errors.New("transport: mesh ID mismatch")
	ErrUnauthorized        = errors.New("transport: peer not authorized by ACL")
	ErrInvalidHandshakeSig = errors.New("transport: invalid handshake signature")
	ErrUnexpectedPeer      = errors.New("transport: remote peer ADNL ID does not match expected target")
)

var tlPubEd25519Prefix = [4]byte{0xc6, 0xb4, 0x13, 0x48}

// DeriveADNLID computes SHA256([0xc6, 0xb4, 0x13, 0x48] || ed25519_pubkey).
func DeriveADNLID(pub ed25519.PublicKey) types.ADNLID {
	h := sha256.New()
	h.Write(tlPubEd25519Prefix[:])
	h.Write(pub)
	var id types.ADNLID
	copy(id[:], h.Sum(nil))
	return id
}

type HandshakeResult struct {
	RemoteID   types.ADNLID
	RemotePub  ed25519.PublicKey
	PeerInfo   *types.PeerInfo
	RemoteCert *auth.DeviceCert
	Conn       *EncryptedConn
}

type helloMsg struct {
	version   byte
	meshID    [32]byte
	ephPub    [32]byte
	staticPub [32]byte
	nonce     [32]byte
}

func (m *helloMsg) marshal() []byte {
	buf := make([]byte, helloSize)
	buf[0] = m.version
	copy(buf[1:33], m.meshID[:])
	copy(buf[33:65], m.ephPub[:])
	copy(buf[65:97], m.staticPub[:])
	copy(buf[97:129], m.nonce[:])
	return buf
}

func unmarshalHello(buf []byte) (helloMsg, error) {
	if len(buf) != helloSize {
		return helloMsg{}, fmt.Errorf("transport: invalid hello length %d", len(buf))
	}
	var m helloMsg
	m.version = buf[0]
	copy(m.meshID[:], buf[1:33])
	copy(m.ephPub[:], buf[33:65])
	copy(m.staticPub[:], buf[65:97])
	copy(m.nonce[:], buf[97:129])
	return m, nil
}

func generateEphemeralX25519() (priv [32]byte, pub [32]byte, err error) {
	if _, err = io.ReadFull(rand.Reader, priv[:]); err != nil {
		return priv, pub, fmt.Errorf("transport: generate ephemeral key: %w", err)
	}
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return priv, pub, fmt.Errorf("transport: compute x25519 pubkey: %w", err)
	}
	copy(pub[:], p)
	return priv, pub, nil
}

func respTranscriptDigest(initHello, respHello []byte) []byte {
	h := sha256.New()
	h.Write([]byte("ton-mesh-handshake-v1-resp"))
	h.Write(initHello)
	h.Write(respHello)
	return h.Sum(nil)
}

func initTranscriptDigest(initHello, respHello, respSig []byte) []byte {
	h := sha256.New()
	h.Write([]byte("ton-mesh-handshake-v1-init"))
	h.Write(initHello)
	h.Write(respHello)
	h.Write(respSig)
	return h.Sum(nil)
}

func deriveSessionKeys(sharedSecret, initHello, respHello, respSig, initSig []byte, isInitiator bool) (txKey, rxKey []byte, err error) {
	h := sha256.New()
	h.Write([]byte("ton-mesh-keys-v1"))
	h.Write(initHello)
	h.Write(respHello)
	h.Write(respSig)
	h.Write(initSig)
	transcriptHash := h.Sum(nil)

	r := hkdf.New(sha256.New, sharedSecret, transcriptHash, []byte("ton-mesh-aead-keys-v1"))
	var keyMat [64]byte
	defer clear(keyMat[:])
	if _, err := io.ReadFull(r, keyMat[:]); err != nil {
		return nil, nil, fmt.Errorf("transport: derive session keys: %w", err)
	}
	initToResp := append([]byte(nil), keyMat[0:32]...)
	respToInit := append([]byte(nil), keyMat[32:64]...)
	if isInitiator {
		return initToResp, respToInit, nil
	}
	return respToInit, initToResp, nil
}

func writeReject(conn net.Conn, reason string) {
	if len(reason) > maxHandshakeErrLen {
		reason = reason[:maxHandshakeErrLen]
	}
	buf := make([]byte, 1+2+len(reason))
	buf[0] = handshakeReject
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(reason)))
	copy(buf[3:], reason)
	_, _ = conn.Write(buf)
}

func readRejectReason(r io.Reader) string {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "connection rejected"
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n > maxHandshakeErrLen {
		return "connection rejected"
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return "connection rejected"
	}
	return string(msg)
}

func encodeOptionalCert(cert *auth.DeviceCert) ([]byte, error) {
	if cert == nil {
		return nil, nil
	}
	raw, err := cert.MarshalJSONBytes()
	if err != nil {
		return nil, fmt.Errorf("transport: encode device cert: %w", err)
	}
	out := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(out[:2], uint16(len(raw)))
	copy(out[2:], raw)
	return out, nil
}

func readOptionalCert(r io.Reader) (*auth.DeviceCert, []byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, nil, fmt.Errorf("transport: read device cert length: %w", err)
	}
	certLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if certLen > auth.MaxDeviceCertBytes {
		return nil, nil, fmt.Errorf("transport: %w (%d bytes)", auth.ErrCertTooLarge, certLen)
	}
	wire := make([]byte, 2+certLen)
	copy(wire[:2], lenBuf[:])
	if certLen == 0 {
		return nil, wire, nil
	}
	if _, err := io.ReadFull(r, wire[2:]); err != nil {
		return nil, nil, fmt.Errorf("transport: read device cert body: %w", err)
	}
	cert, err := auth.ParseDeviceCertJSON(wire[2:])
	if err != nil {
		return nil, nil, fmt.Errorf("transport: parse device cert: %w", err)
	}
	return cert, wire, nil
}

func checkACL(ctx context.Context, acl types.ACLProvider, id types.ADNLID) (*types.PeerInfo, error) {
	return checkACLWithCert(ctx, acl, id, nil)
}

func checkACLWithCert(ctx context.Context, acl types.ACLProvider, id types.ADNLID, cert *auth.DeviceCert) (*types.PeerInfo, error) {
	if acl == nil {
		return nil, nil
	}
	var (
		decision *types.ACLDecision
		err      error
	)
	if certACL, ok := acl.(auth.CertACLProvider); ok {
		decision, err = certACL.AuthorizeWithCert(ctx, id, cert)
	} else {
		decision, err = acl.IsAuthorized(ctx, id)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	if decision == nil || !decision.Allowed {
		reason := "denied"
		if decision != nil && decision.Reason != "" {
			reason = decision.Reason
		}
		return nil, fmt.Errorf("%w: %s", ErrUnauthorized, reason)
	}
	return decision.Peer, nil
}

// ClientHandshake runs the initiator X25519+Ed25519 handshake; expectedRemoteID is optional.
func ClientHandshake(
	ctx context.Context,
	conn net.Conn,
	priv ed25519.PrivateKey,
	meshID [32]byte,
	acl types.ACLProvider,
	expectedRemoteID types.ADNLID,
	timeout time.Duration,
) (*HandshakeResult, error) {
	return ClientHandshakeWithCert(ctx, conn, priv, meshID, acl, expectedRemoteID, nil, timeout)
}

// ClientHandshakeWithCert runs the v1 handshake and optionally attaches localCert in the signed transcript.
func ClientHandshakeWithCert(
	ctx context.Context,
	conn net.Conn,
	priv ed25519.PrivateKey,
	meshID [32]byte,
	acl types.ACLProvider,
	expectedRemoteID types.ADNLID,
	localCert *auth.DeviceCert,
	timeout time.Duration,
) (*HandshakeResult, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}()

	ephPriv, ephPub, err := generateEphemeralX25519()
	if err != nil {
		return nil, err
	}
	defer clear(ephPriv[:])
	var nonce [32]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}

	certWire, err := encodeOptionalCert(localCert)
	if err != nil {
		return nil, err
	}

	pub := priv.Public().(ed25519.PublicKey)
	initVer := handshakeVersion
	if len(certWire) > 0 {
		initVer |= handshakeFlagDeviceCert
	} else if _, ok := acl.(auth.CertACLProvider); ok {
		// Advertise cert capability with certLen=0 so DeviceCert-only responders can still send their cert.
		initVer |= handshakeFlagDeviceCert
		certWire = []byte{0, 0}
	}
	initMsg := helloMsg{
		version: initVer,
		meshID:  meshID,
		ephPub:  ephPub,
		nonce:   nonce,
	}
	copy(initMsg.staticPub[:], pub)
	initBytes := append(initMsg.marshal(), certWire...)

	if _, err := conn.Write(initBytes); err != nil {
		return nil, fmt.Errorf("transport: send client hello: %w", err)
	}

	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		return nil, fmt.Errorf("transport: read server hello header: %w", err)
	}
	if first[0] == handshakeReject {
		reason := readRejectReason(conn)
		return nil, fmt.Errorf("transport: remote rejected handshake: %s", reason)
	}
	respBaseVer := first[0] &^ handshakeFlagDeviceCert
	respHasCert := (first[0] & handshakeFlagDeviceCert) != 0
	if respBaseVer != handshakeVersion {
		return nil, fmt.Errorf("transport: unsupported handshake version 0x%02x", first[0])
	}

	respHelloBuf := make([]byte, helloSize)
	respHelloBuf[0] = first[0]
	if _, err := io.ReadFull(conn, respHelloBuf[1:]); err != nil {
		return nil, fmt.Errorf("transport: read server hello: %w", err)
	}
	respBytes := respHelloBuf

	var remoteCert *auth.DeviceCert
	if respHasCert {
		var respCertWire []byte
		remoteCert, respCertWire, err = readOptionalCert(conn)
		if err != nil {
			writeReject(conn, err.Error())
			return nil, err
		}
		respBytes = append(respBytes, respCertWire...)
	}

	respSig := make([]byte, ed25519.SignatureSize)
	if _, err := io.ReadFull(conn, respSig); err != nil {
		return nil, fmt.Errorf("transport: read server signature: %w", err)
	}

	respMsg, err := unmarshalHello(respHelloBuf)
	if err != nil {
		return nil, err
	}
	if respMsg.meshID != meshID {
		writeReject(conn, ErrMeshIDMismatch.Error())
		return nil, ErrMeshIDMismatch
	}

	remotePub := ed25519.PublicKey(append([]byte(nil), respMsg.staticPub[:]...))
	remoteID := DeriveADNLID(remotePub)

	if !expectedRemoteID.IsZero() && remoteID != expectedRemoteID {
		writeReject(conn, ErrUnexpectedPeer.Error())
		return nil, fmt.Errorf("%w: got %s, want %s", ErrUnexpectedPeer, remoteID.ShortHex(), expectedRemoteID.ShortHex())
	}

	if !ed25519.Verify(remotePub, respTranscriptDigest(initBytes, respBytes), respSig) {
		writeReject(conn, ErrInvalidHandshakeSig.Error())
		return nil, ErrInvalidHandshakeSig
	}

	peerInfo, err := checkACLWithCert(ctx, acl, remoteID, remoteCert)
	if err != nil {
		writeReject(conn, "unauthorized")
		return nil, err
	}

	sharedSecret, err := curve25519.X25519(ephPriv[:], respMsg.ephPub[:])
	if err != nil {
		writeReject(conn, "invalid ephemeral key")
		return nil, fmt.Errorf("transport: x25519 key agreement: %w", err)
	}
	defer clear(sharedSecret)

	initSig := ed25519.Sign(priv, initTranscriptDigest(initBytes, respBytes, respSig))
	fin := make([]byte, 1+ed25519.SignatureSize)
	fin[0] = handshakeVersion
	copy(fin[1:], initSig)
	if _, err := conn.Write(fin); err != nil {
		return nil, fmt.Errorf("transport: send client finish: %w", err)
	}

	txKey, rxKey, err := deriveSessionKeys(sharedSecret, initBytes, respBytes, respSig, initSig, true)
	if err != nil {
		return nil, err
	}
	defer clear(txKey)
	defer clear(rxKey)
	encConn, err := NewEncryptedConn(conn, txKey, rxKey)
	if err != nil {
		return nil, err
	}
	return &HandshakeResult{
		RemoteID:   remoteID,
		RemotePub:  remotePub,
		PeerInfo:   peerInfo,
		RemoteCert: remoteCert,
		Conn:       encConn,
	}, nil
}

// ServerHandshake runs the responder X25519+Ed25519 handshake.
func ServerHandshake(
	ctx context.Context,
	conn net.Conn,
	priv ed25519.PrivateKey,
	meshID [32]byte,
	acl types.ACLProvider,
	timeout time.Duration,
) (*HandshakeResult, error) {
	return ServerHandshakeWithCert(ctx, conn, priv, meshID, acl, nil, timeout)
}

// ServerHandshakeWithCert runs the v1 responder handshake and verifies any peer-presented DeviceCert.
func ServerHandshakeWithCert(
	ctx context.Context,
	conn net.Conn,
	priv ed25519.PrivateKey,
	meshID [32]byte,
	acl types.ACLProvider,
	localCert *auth.DeviceCert,
	timeout time.Duration,
) (*HandshakeResult, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}()

	initHelloBuf := make([]byte, helloSize)
	if _, err := io.ReadFull(conn, initHelloBuf); err != nil {
		return nil, fmt.Errorf("transport: read client hello: %w", err)
	}
	initMsg, err := unmarshalHello(initHelloBuf)
	if err != nil {
		return nil, err
	}
	clientBaseVer := initMsg.version &^ handshakeFlagDeviceCert
	clientHasCert := (initMsg.version & handshakeFlagDeviceCert) != 0
	if clientBaseVer != handshakeVersion {
		writeReject(conn, "unsupported handshake version")
		return nil, fmt.Errorf("transport: unsupported handshake version 0x%02x", initMsg.version)
	}

	initBytes := initHelloBuf
	var remoteCert *auth.DeviceCert
	if clientHasCert {
		var certWire []byte
		remoteCert, certWire, err = readOptionalCert(conn)
		if err != nil {
			writeReject(conn, err.Error())
			return nil, err
		}
		initBytes = append(initBytes, certWire...)
	}

	if initMsg.meshID != meshID {
		writeReject(conn, ErrMeshIDMismatch.Error())
		return nil, ErrMeshIDMismatch
	}

	remotePub := ed25519.PublicKey(append([]byte(nil), initMsg.staticPub[:]...))
	remoteID := DeriveADNLID(remotePub)

	peerInfo, err := checkACLWithCert(ctx, acl, remoteID, remoteCert)
	if err != nil {
		writeReject(conn, "unauthorized")
		return nil, err
	}

	ephPriv, ephPub, err := generateEphemeralX25519()
	if err != nil {
		return nil, err
	}
	defer clear(ephPriv[:])
	var nonce [32]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}

	sharedSecret, err := curve25519.X25519(ephPriv[:], initMsg.ephPub[:])
	if err != nil {
		writeReject(conn, "invalid ephemeral key")
		return nil, fmt.Errorf("transport: x25519 key agreement: %w", err)
	}
	defer clear(sharedSecret)

	var respCertWire []byte
	respVer := handshakeVersion
	if localCert != nil && clientHasCert {
		respCertWire, err = encodeOptionalCert(localCert)
		if err != nil {
			return nil, err
		}
		if len(respCertWire) > 0 {
			respVer |= handshakeFlagDeviceCert
		}
	}

	pub := priv.Public().(ed25519.PublicKey)
	respMsg := helloMsg{
		version: respVer,
		meshID:  meshID,
		ephPub:  ephPub,
		nonce:   nonce,
	}
	copy(respMsg.staticPub[:], pub)
	respBytes := append(respMsg.marshal(), respCertWire...)

	respSig := ed25519.Sign(priv, respTranscriptDigest(initBytes, respBytes))
	respPacket := append(append([]byte(nil), respBytes...), respSig...)

	if _, err := conn.Write(respPacket); err != nil {
		return nil, fmt.Errorf("transport: send server hello: %w", err)
	}

	var finHdr [1]byte
	if _, err := io.ReadFull(conn, finHdr[:]); err != nil {
		return nil, fmt.Errorf("transport: read client finish header: %w", err)
	}
	if finHdr[0] == handshakeReject {
		reason := readRejectReason(conn)
		return nil, fmt.Errorf("transport: remote rejected handshake: %s", reason)
	}
	if finHdr[0] != handshakeVersion {
		return nil, fmt.Errorf("transport: unexpected finish marker 0x%02x", finHdr[0])
	}

	initSig := make([]byte, ed25519.SignatureSize)
	if _, err := io.ReadFull(conn, initSig); err != nil {
		return nil, fmt.Errorf("transport: read client signature: %w", err)
	}

	if !ed25519.Verify(remotePub, initTranscriptDigest(initBytes, respBytes, respSig), initSig) {
		return nil, ErrInvalidHandshakeSig
	}

	txKey, rxKey, err := deriveSessionKeys(sharedSecret, initBytes, respBytes, respSig, initSig, false)
	if err != nil {
		return nil, err
	}
	defer clear(txKey)
	defer clear(rxKey)
	encConn, err := NewEncryptedConn(conn, txKey, rxKey)
	if err != nil {
		return nil, err
	}
	return &HandshakeResult{
		RemoteID:   remoteID,
		RemotePub:  remotePub,
		PeerInfo:   peerInfo,
		RemoteCert: remoteCert,
		Conn:       encConn,
	}, nil
}
