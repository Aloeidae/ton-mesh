package relay

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	MsgRegister   byte = 0x01
	MsgRegisterOK byte = 0x02
	MsgError      byte = 0x03
	MsgConnect    byte = 0x04
	MsgIncoming   byte = 0x05
	MsgAccept     byte = 0x06
	MsgBridged    byte = 0x07
	MsgPing       byte = 0x08
	MsgPong       byte = 0x09
)

const (
	maxErrorMsgLen      = 1024
	maxTimestampSkew    = 300 // seconds
	registerSignDomain  = "ton-mesh-relay-register-v1"
	connectSignDomain   = "ton-mesh-relay-connect-v1"
	defaultWriteTimeout = 5 * time.Second
)

var (
	ErrInvalidSignature        = errors.New("relay: invalid registration signature")
	ErrInvalidConnectSignature = errors.New("relay: invalid connect signature")
	ErrADNLIDMismatch          = errors.New("relay: ADNL ID does not match ed25519 public key")
	ErrPeerNotFound            = errors.New("relay: target peer not registered")
	ErrSessionNotFound         = errors.New("relay: session not found")
	ErrClientClosed            = errors.New("relay: client closed")
)

var tlPubEd25519Prefix = [4]byte{0xc6, 0xb4, 0x13, 0x48}

// SHA256(TL ed25519 tag || pubkey)
func deriveADNLID(pub ed25519.PublicKey) types.ADNLID {
	h := sha256.New()
	h.Write(tlPubEd25519Prefix[:])
	h.Write(pub)
	var id types.ADNLID
	copy(id[:], h.Sum(nil))
	return id
}

func registerSignPayload(adnlID types.ADNLID, pub ed25519.PublicKey, timestamp int64) []byte {
	buf := make([]byte, 0, len(registerSignDomain)+32+32+8)
	buf = append(buf, registerSignDomain...)
	buf = append(buf, adnlID[:]...)
	buf = append(buf, pub...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(timestamp))
	buf = append(buf, ts[:]...)
	return buf
}

func connectSignPayload(targetID, sourceID types.ADNLID, pub ed25519.PublicKey, timestamp int64) []byte {
	buf := make([]byte, 0, len(connectSignDomain)+32+32+32+8)
	buf = append(buf, connectSignDomain...)
	buf = append(buf, targetID[:]...)
	buf = append(buf, sourceID[:]...)
	buf = append(buf, pub...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(timestamp))
	buf = append(buf, ts[:]...)
	return buf
}

func writeErrorMsg(w io.Writer, msg string) error {
	if len(msg) > maxErrorMsgLen {
		msg = msg[:maxErrorMsgLen]
	}
	if dw, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = dw.SetWriteDeadline(time.Now().Add(defaultWriteTimeout))
	}
	buf := make([]byte, 1+2+len(msg))
	buf[0] = MsgError
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(msg)))
	copy(buf[3:], msg)
	_, err := w.Write(buf)
	return err
}

func readErrorMsgBody(r io.Reader) (string, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n > maxErrorMsgLen {
		return "", fmt.Errorf("relay: error message too long (%d bytes)", n)
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return "", err
	}
	return string(msg), nil
}
