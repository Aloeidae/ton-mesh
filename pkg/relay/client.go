package relay

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

type incomingSession struct {
	conn     net.Conn
	sourceID types.ADNLID
}

type Client struct {
	relayAddr string
	priv      ed25519.PrivateKey
	localID   types.ADNLID

	mu           sync.Mutex
	ctrlConn     net.Conn
	onDisconnect func()
	closed       bool
	lastRegTS    int64
	ctx          context.Context
	cancel       context.CancelFunc
	done         chan struct{}
	incomingCh   chan incomingSession
	wg           sync.WaitGroup
}

func NewClient(relayAddr string, priv ed25519.PrivateKey, localID types.ADNLID) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{
		relayAddr:  relayAddr,
		priv:       priv,
		localID:    localID,
		ctx:        ctx,
		cancel:     cancel,
		done:       make(chan struct{}),
		incomingCh: make(chan incomingSession, 64),
	}
}

func (c *Client) RelayAddr() string {
	return c.relayAddr
}

func (c *Client) SetOnDisconnect(fn func()) {
	c.mu.Lock()
	c.onDisconnect = fn
	c.mu.Unlock()
}

func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed && c.ctrlConn != nil
}

func (c *Client) Register(ctx context.Context) error {
	if len(c.priv) != ed25519.PrivateKeySize {
		return errors.New("relay: invalid ed25519 private key")
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClientClosed
	}
	c.mu.Unlock()

	dialer := net.Dialer{Timeout: defaultHandshakeTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", c.relayAddr)
	if err != nil {
		return fmt.Errorf("relay: dial %s: %w", c.relayAddr, err)
	}

	pub := c.priv.Public().(ed25519.PublicKey)
	c.mu.Lock()
	ts := time.Now().Unix()
	if ts <= c.lastRegTS {
		ts = c.lastRegTS + 1
	}
	c.lastRegTS = ts
	c.mu.Unlock()
	payload := registerSignPayload(c.localID, pub, ts)
	sig := ed25519.Sign(c.priv, payload)

	// [1B MsgRegister][32B adnl_id][32B pub][8B timestamp][64B sig] = 137 bytes
	var frame [1 + 32 + 32 + 8 + 64]byte
	frame[0] = MsgRegister
	copy(frame[1:33], c.localID[:])
	copy(frame[33:65], pub)
	binary.BigEndian.PutUint64(frame[65:73], uint64(ts))
	copy(frame[73:137], sig)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})

	_ = conn.SetDeadline(time.Now().Add(defaultHandshakeTimeout))
	if _, err := conn.Write(frame[:]); err != nil {
		stopCancel()
		_ = conn.Close()
		return fmt.Errorf("relay: send REGISTER: %w", err)
	}

	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		stopCancel()
		_ = conn.Close()
		return fmt.Errorf("relay: read REGISTER response: %w", err)
	}

	switch resp[0] {
	case MsgRegisterOK:
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	case MsgError:
		msg, _ := readErrorMsgBody(conn)
		stopCancel()
		_ = conn.Close()
		return fmt.Errorf("relay: registration rejected: %s", msg)
	default:
		stopCancel()
		_ = conn.Close()
		return fmt.Errorf("relay: unexpected registration response 0x%02x", resp[0])
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return ErrClientClosed
	}
	if c.ctrlConn != nil {
		_ = c.ctrlConn.Close()
	}
	c.ctrlConn = conn
	c.mu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.controlLoop(conn)
	}()

	return nil
}

func (c *Client) controlLoop(conn net.Conn) {
	defer func() {
		_ = conn.Close()
		c.mu.Lock()
		isCurrent := c.ctrlConn == conn
		if isCurrent {
			c.ctrlConn = nil
		}
		closed := c.closed
		cb := c.onDisconnect
		c.mu.Unlock()
		if isCurrent && !closed && cb != nil {
			cb()
		}
	}()

	var hdr [1]byte
	for {
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		if hdr[0] != MsgIncoming {
			return
		}
		// [32B source_adnl_id][8B session_id]
		var body [32 + 8]byte
		if _, err := io.ReadFull(conn, body[:]); err != nil {
			return
		}
		var sourceID types.ADNLID
		copy(sourceID[:], body[0:32])
		sessionID := binary.BigEndian.Uint64(body[32:40])

		c.wg.Add(1)
		go func(src types.ADNLID, sid uint64) {
			defer c.wg.Done()
			c.acceptDataSession(src, sid)
		}(sourceID, sessionID)
	}
}

func (c *Client) acceptDataSession(sourceID types.ADNLID, sessionID uint64) {
	dialer := net.Dialer{Timeout: defaultHandshakeTimeout}
	dataConn, err := dialer.DialContext(c.ctx, "tcp", c.relayAddr)
	if err != nil {
		return
	}

	stopCancel := context.AfterFunc(c.ctx, func() {
		_ = dataConn.SetDeadline(time.Now())
	})

	var frame [1 + 8]byte
	frame[0] = MsgAccept
	binary.BigEndian.PutUint64(frame[1:9], sessionID)

	_ = dataConn.SetDeadline(time.Now().Add(defaultHandshakeTimeout))
	if _, err := dataConn.Write(frame[:]); err != nil {
		stopCancel()
		_ = dataConn.Close()
		return
	}

	var resp [1]byte
	if _, err := io.ReadFull(dataConn, resp[:]); err != nil {
		stopCancel()
		_ = dataConn.Close()
		return
	}
	if resp[0] != MsgBridged {
		stopCancel()
		_ = dataConn.Close()
		return
	}
	stopCancel()
	_ = dataConn.SetDeadline(time.Time{})

	select {
	case c.incomingCh <- incomingSession{conn: dataConn, sourceID: sourceID}:
	case <-c.done:
		_ = dataConn.Close()
	}
}

func (c *Client) DialPeer(ctx context.Context, targetID types.ADNLID) (net.Conn, error) {
	if len(c.priv) != ed25519.PrivateKeySize {
		return nil, errors.New("relay: invalid ed25519 private key")
	}

	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, ErrClientClosed
	}

	dialer := net.Dialer{Timeout: defaultHandshakeTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", c.relayAddr)
	if err != nil {
		return nil, fmt.Errorf("relay: dial %s: %w", c.relayAddr, err)
	}

	pub := c.priv.Public().(ed25519.PublicKey)
	ts := time.Now().Unix()
	sig := ed25519.Sign(c.priv, connectSignPayload(targetID, c.localID, pub, ts))

	// [1B MsgConnect][32B target_adnl_id][32B source_adnl_id][32B pub][8B timestamp][64B sig] = 169 bytes
	var frame [1 + 32 + 32 + 32 + 8 + 64]byte
	frame[0] = MsgConnect
	copy(frame[1:33], targetID[:])
	copy(frame[33:65], c.localID[:])
	copy(frame[65:97], pub)
	binary.BigEndian.PutUint64(frame[97:105], uint64(ts))
	copy(frame[105:169], sig)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})

	deadline := time.Now().Add(defaultAcceptTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(frame[:]); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("relay: send CONNECT: %w", err)
	}

	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		stopCancel()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("relay: read CONNECT response: %w", err)
	}

	switch resp[0] {
	case MsgBridged:
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	case MsgError:
		msg, _ := readErrorMsgBody(conn)
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("relay: connect to %s failed: %s", targetID.ShortHex(), msg)
	default:
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("relay: unexpected connect response 0x%02x", resp[0])
	}
}

func (c *Client) Accept() (net.Conn, types.ADNLID, error) {
	select {
	case inc := <-c.incomingCh:
		return inc.conn, inc.sourceID, nil
	case <-c.done:
		return nil, types.ADNLID{}, ErrClientClosed
	}
}

func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	ctrl := c.ctrlConn
	c.ctrlConn = nil
	close(c.done)
	c.mu.Unlock()

	c.cancel()

	var err error
	if ctrl != nil {
		err = ctrl.Close()
	}

	c.wg.Wait()

	for {
		select {
		case inc := <-c.incomingCh:
			_ = inc.conn.Close()
		default:
			return err
		}
	}
}
