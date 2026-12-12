package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	HandshakeVersionPQC byte = 0x02
)

func deriveHybridSessionKeys(x25519Secret, mlkemSecret, initMsg, respMsg, respSig, initSig []byte, isInitiator bool) (txKey, rxKey []byte, err error) {
	h := sha256.New()
	h.Write([]byte("ton-mesh-keys-v2-pqc"))
	h.Write(initMsg)
	h.Write(respMsg)
	h.Write(respSig)
	h.Write(initSig)
	transcriptHash := h.Sum(nil)

	ikm := make([]byte, 0, len(x25519Secret)+len(mlkemSecret))
	ikm = append(ikm, x25519Secret...)
	ikm = append(ikm, mlkemSecret...)
	defer clear(ikm)

	r := hkdf.New(sha256.New, ikm, transcriptHash, []byte("ton-mesh-aead-keys-v2-pqc"))
	var keyMat [64]byte
	defer clear(keyMat[:])
	if _, err := io.ReadFull(r, keyMat[:]); err != nil {
		return nil, nil, fmt.Errorf("transport: derive hybrid session keys: %w", err)
	}
	initToResp := append([]byte(nil), keyMat[0:32]...)
	respToInit := append([]byte(nil), keyMat[32:64]...)
	if isInitiator {
		return initToResp, respToInit, nil
	}
	return respToInit, initToResp, nil
}

// ClientHandshakePQC runs a hybrid X25519 + ML-KEM-768 + Ed25519 handshake (v2).
func ClientHandshakePQC(
	ctx context.Context,
	conn net.Conn,
	priv ed25519.PrivateKey,
	meshID [32]byte,
	acl types.ACLProvider,
	expectedRemoteID types.ADNLID,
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

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("transport: generate ml-kem-768 key: %w", err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()

	var nonce [32]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}

	pub := priv.Public().(ed25519.PublicKey)
	initHdr := helloMsg{
		version: HandshakeVersionPQC,
		meshID:  meshID,
		ephPub:  ephPub,
		nonce:   nonce,
	}
	copy(initHdr.staticPub[:], pub)
	initBytes := append(initHdr.marshal(), ekBytes...)

	if _, err := conn.Write(initBytes); err != nil {
		return nil, fmt.Errorf("transport: send pqc client hello: %w", err)
	}

	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		return nil, fmt.Errorf("transport: read pqc server hello header: %w", err)
	}
	if first[0] == handshakeReject {
		return nil, fmt.Errorf("transport: remote rejected pqc handshake: %s", readRejectReason(conn))
	}
	if first[0] != HandshakeVersionPQC {
		return nil, fmt.Errorf("transport: unsupported pqc handshake version 0x%02x", first[0])
	}

	respBodyLen := helloSize + mlkem.CiphertextSize768
	respPacket := make([]byte, respBodyLen+ed25519.SignatureSize)
	respPacket[0] = first[0]
	if _, err := io.ReadFull(conn, respPacket[1:]); err != nil {
		return nil, fmt.Errorf("transport: read pqc server hello: %w", err)
	}
	respBytes := respPacket[:respBodyLen]
	respSig := respPacket[respBodyLen:]

	respMsg, err := unmarshalHello(respBytes[:helloSize])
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
		return nil, ErrUnexpectedPeer
	}
	if !ed25519.Verify(remotePub, respTranscriptDigest(initBytes, respBytes), respSig) {
		writeReject(conn, ErrInvalidHandshakeSig.Error())
		return nil, ErrInvalidHandshakeSig
	}

	peerInfo, err := checkACL(ctx, acl, remoteID)
	if err != nil {
		writeReject(conn, err.Error())
		return nil, err
	}

	xSecret, err := curve25519.X25519(ephPriv[:], respMsg.ephPub[:])
	if err != nil {
		writeReject(conn, "invalid ephemeral key")
		return nil, fmt.Errorf("transport: x25519 key agreement: %w", err)
	}
	defer clear(xSecret)

	kemSecret, err := dk.Decapsulate(respBytes[helloSize:])
	if err != nil {
		writeReject(conn, "invalid ml-kem ciphertext")
		return nil, fmt.Errorf("transport: ml-kem decapsulate: %w", err)
	}
	defer clear(kemSecret)

	initSig := ed25519.Sign(priv, initTranscriptDigest(initBytes, respBytes, respSig))
	fin := make([]byte, 1+ed25519.SignatureSize)
	fin[0] = HandshakeVersionPQC
	copy(fin[1:], initSig)
	if _, err := conn.Write(fin); err != nil {
		return nil, fmt.Errorf("transport: send pqc client finish: %w", err)
	}

	txKey, rxKey, err := deriveHybridSessionKeys(xSecret, kemSecret, initBytes, respBytes, respSig, initSig, true)
	if err != nil {
		return nil, err
	}
	encConn, err := NewEncryptedConn(conn, txKey, rxKey)
	if err != nil {
		return nil, err
	}
	return &HandshakeResult{
		RemoteID:  remoteID,
		RemotePub: remotePub,
		PeerInfo:  peerInfo,
		Conn:      encConn,
	}, nil
}

// ServerHandshakePQC runs the responder hybrid X25519 + ML-KEM-768 + Ed25519 handshake (v2).
func ServerHandshakePQC(
	ctx context.Context,
	conn net.Conn,
	priv ed25519.PrivateKey,
	meshID [32]byte,
	acl types.ACLProvider,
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

	initBytes := make([]byte, helloSize+mlkem.EncapsulationKeySize768)
	if _, err := io.ReadFull(conn, initBytes); err != nil {
		return nil, fmt.Errorf("transport: read pqc client hello: %w", err)
	}
	initMsg, err := unmarshalHello(initBytes[:helloSize])
	if err != nil {
		return nil, err
	}
	if initMsg.version != HandshakeVersionPQC {
		writeReject(conn, "unsupported pqc handshake version")
		return nil, fmt.Errorf("transport: unsupported pqc handshake version 0x%02x", initMsg.version)
	}
	if initMsg.meshID != meshID {
		writeReject(conn, ErrMeshIDMismatch.Error())
		return nil, ErrMeshIDMismatch
	}

	remotePub := ed25519.PublicKey(append([]byte(nil), initMsg.staticPub[:]...))
	remoteID := DeriveADNLID(remotePub)
	peerInfo, err := checkACL(ctx, acl, remoteID)
	if err != nil {
		writeReject(conn, err.Error())
		return nil, err
	}

	ek, err := mlkem.NewEncapsulationKey768(initBytes[helloSize:])
	if err != nil {
		writeReject(conn, "invalid ml-kem encapsulation key")
		return nil, fmt.Errorf("transport: parse ml-kem key: %w", err)
	}
	kemSecret, kemCT := ek.Encapsulate()
	defer clear(kemSecret)

	ephPriv, ephPub, err := generateEphemeralX25519()
	if err != nil {
		return nil, err
	}
	defer clear(ephPriv[:])

	var nonce [32]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}

	xSecret, err := curve25519.X25519(ephPriv[:], initMsg.ephPub[:])
	if err != nil {
		writeReject(conn, "invalid ephemeral key")
		return nil, fmt.Errorf("transport: x25519 key agreement: %w", err)
	}
	defer clear(xSecret)

	pub := priv.Public().(ed25519.PublicKey)
	respMsg := helloMsg{
		version: HandshakeVersionPQC,
		meshID:  meshID,
		ephPub:  ephPub,
		nonce:   nonce,
	}
	copy(respMsg.staticPub[:], pub)
	respBytes := append(respMsg.marshal(), kemCT...)
	respSig := ed25519.Sign(priv, respTranscriptDigest(initBytes, respBytes))

	respPacket := append(respBytes, respSig...)
	if _, err := conn.Write(respPacket); err != nil {
		return nil, fmt.Errorf("transport: send pqc server hello: %w", err)
	}

	var finHdr [1]byte
	if _, err := io.ReadFull(conn, finHdr[:]); err != nil {
		return nil, fmt.Errorf("transport: read pqc client finish header: %w", err)
	}
	if finHdr[0] == handshakeReject {
		return nil, fmt.Errorf("transport: remote rejected pqc handshake: %s", readRejectReason(conn))
	}
	if finHdr[0] != HandshakeVersionPQC {
		return nil, fmt.Errorf("transport: unexpected pqc finish marker 0x%02x", finHdr[0])
	}

	initSig := make([]byte, ed25519.SignatureSize)
	if _, err := io.ReadFull(conn, initSig); err != nil {
		return nil, fmt.Errorf("transport: read pqc client signature: %w", err)
	}
	if !ed25519.Verify(remotePub, initTranscriptDigest(initBytes, respBytes, respSig), initSig) {
		return nil, ErrInvalidHandshakeSig
	}

	txKey, rxKey, err := deriveHybridSessionKeys(xSecret, kemSecret, initBytes, respBytes, respSig, initSig, false)
	if err != nil {
		return nil, err
	}
	encConn, err := NewEncryptedConn(conn, txKey, rxKey)
	if err != nil {
		return nil, err
	}
	return &HandshakeResult{
		RemoteID:  remoteID,
		RemotePub: remotePub,
		PeerInfo:  peerInfo,
		Conn:      encConn,
	}, nil
}
