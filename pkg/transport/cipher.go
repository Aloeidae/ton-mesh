package transport

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	MaxFramePlaintext = 32 * 1024
)

var (
	ErrDecryptFailed  = errors.New("transport: ciphertext authentication failed")
	ErrNonceExhausted = errors.New("transport: AEAD nonce space exhausted")
	ErrFrameTooLarge  = errors.New("transport: encrypted frame exceeds maximum allowed size")
)

// EncryptedConn wraps net.Conn with length-prefixed ChaCha20-Poly1305 frames.
type EncryptedConn struct {
	bytesTx atomic.Uint64
	bytesRx atomic.Uint64

	conn net.Conn

	txAEAD  cipher.AEAD
	rxAEAD  cipher.AEAD
	txNonce uint64
	rxNonce uint64

	writeMu sync.Mutex
	readMu  sync.Mutex
	readBuf []byte
}

func NewEncryptedConn(conn net.Conn, txKey, rxKey []byte) (*EncryptedConn, error) {
	txAEAD, err := chacha20poly1305.New(txKey)
	if err != nil {
		return nil, fmt.Errorf("transport: init tx AEAD: %w", err)
	}
	rxAEAD, err := chacha20poly1305.New(rxKey)
	if err != nil {
		return nil, fmt.Errorf("transport: init rx AEAD: %w", err)
	}
	return &EncryptedConn{
		conn:   conn,
		txAEAD: txAEAD,
		rxAEAD: rxAEAD,
	}, nil
}

func makeNonce(counter uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	// First 4 bytes zero; last 8 bytes big-endian counter.
	binary.BigEndian.PutUint64(nonce[4:], counter)
	return nonce
}

func (c *EncryptedConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}

	totalWritten := 0
	overhead := c.txAEAD.Overhead()

	for len(p) > 0 {
		if c.txNonce == math.MaxUint64 {
			return totalWritten, ErrNonceExhausted
		}
		chunkLen := len(p)
		if chunkLen > MaxFramePlaintext {
			chunkLen = MaxFramePlaintext
		}
		chunk := p[:chunkLen]
		p = p[chunkLen:]

		ctLen := chunkLen + overhead
		frame := make([]byte, 4+ctLen)
		binary.BigEndian.PutUint32(frame[:4], uint32(ctLen))

		nonce := makeNonce(c.txNonce)
		// Bind 4-byte length prefix as AAD.
		c.txAEAD.Seal(frame[4:4], nonce[:], chunk, frame[:4])
		c.txNonce++

		if _, err := c.conn.Write(frame); err != nil {
			return totalWritten, err
		}
		totalWritten += chunkLen
		c.bytesTx.Add(uint64(chunkLen))
	}
	return totalWritten, nil
}

func (c *EncryptedConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	if c.rxNonce == math.MaxUint64 {
		return 0, ErrNonceExhausted
	}

	var lenHdr [4]byte
	if _, err := io.ReadFull(c.conn, lenHdr[:]); err != nil {
		return 0, err
	}
	ctLen := int(binary.BigEndian.Uint32(lenHdr[:]))
	overhead := c.rxAEAD.Overhead()
	if ctLen < overhead || ctLen > MaxFramePlaintext+overhead {
		return 0, ErrFrameTooLarge
	}

	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(c.conn, ct); err != nil {
		return 0, err
	}

	nonce := makeNonce(c.rxNonce)
	pt, err := c.rxAEAD.Open(ct[:0], nonce[:], ct, lenHdr[:])
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrDecryptFailed, err)
	}
	c.rxNonce++
	c.bytesRx.Add(uint64(len(pt)))

	n := copy(p, pt)
	if n < len(pt) {
		c.readBuf = append(c.readBuf[:0], pt[n:]...)
	}
	return n, nil
}

func (c *EncryptedConn) BytesTx() uint64 {
	return c.bytesTx.Load()
}

func (c *EncryptedConn) BytesRx() uint64 {
	return c.bytesRx.Load()
}

func (c *EncryptedConn) Close() error {
	return c.conn.Close()
}

func (c *EncryptedConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *EncryptedConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *EncryptedConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *EncryptedConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *EncryptedConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}
