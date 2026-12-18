package relay

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const (
	DefaultProbeInterval    = 15 * time.Second
	DefaultProbeTimeout     = 3 * time.Second
	DefaultFailureThreshold = 2
	DefaultBaseCooldown     = 2 * time.Second
	DefaultMaxCooldown      = 60 * time.Second
)

var (
	ErrNoRelaysConfigured = errors.New("relay: no relay addresses configured")
	ErrNoHealthyRelays    = errors.New("relay: no healthy relays available")
)

type RelayHealth struct {
	Addr                string    `json:"addr"`
	Healthy             bool      `json:"healthy"`
	Active              bool      `json:"active"`
	RTTMs               float64   `json:"rtt_ms"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	LastChecked         time.Time `json:"last_checked,omitempty"`
	CooldownUntil       time.Time `json:"cooldown_until,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
}

type PoolStats struct {
	ActiveRelay   string        `json:"active_relay"`
	HealthyCount  int           `json:"healthy_count"`
	TotalCount    int           `json:"total_count"`
	FailoverCount uint64        `json:"failover_count"`
	Relays        []RelayHealth `json:"relays"`
}

type PoolConfig struct {
	Addrs            []string
	PrivateKey       ed25519.PrivateKey
	LocalID          types.ADNLID
	ProbeInterval    time.Duration
	ProbeTimeout     time.Duration
	FailureThreshold int
	BaseCooldown     time.Duration
	MaxCooldown      time.Duration
	OnFailover       func(from, to string)
}

type relayEntry struct {
	index               int
	addr                string
	healthy             bool
	rttMs               float64
	consecutiveFailures int
	lastChecked         time.Time
	cooldownUntil       time.Time
	lastError           string
}

type poolIncoming struct {
	conn      net.Conn
	sourceID  types.ADNLID
	relayAddr string
}

// RelayPool monitors multiple relays, tracks RTT/failures/cooldown, and fails over automatically.
type RelayPool struct {
	priv             ed25519.PrivateKey
	localID          types.ADNLID
	probeInterval    time.Duration
	probeTimeout     time.Duration
	failureThreshold int
	baseCooldown     time.Duration
	maxCooldown      time.Duration
	onFailover       func(from, to string)

	mu            sync.Mutex
	failoverMu    sync.Mutex
	entries       []*relayEntry
	byAddr        map[string]*relayEntry
	activeIdx     int
	activeClient  *Client
	activeGen     uint64
	failoverCount uint64
	starting      bool
	started       bool
	closed        bool
	cancel        context.CancelFunc

	done         chan struct{}
	incomingCh   chan poolIncoming
	disconnectCh chan uint64
	wg           sync.WaitGroup
}

func NewRelayPool(cfg PoolConfig) (*RelayPool, error) {
	if len(cfg.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("relay: invalid ed25519 private key")
	}

	seen := make(map[string]struct{}, len(cfg.Addrs))
	entries := make([]*relayEntry, 0, len(cfg.Addrs))
	byAddr := make(map[string]*relayEntry, len(cfg.Addrs))
	for _, raw := range cfg.Addrs {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		entry := &relayEntry{
			index: len(entries),
			addr:  addr,
		}
		entries = append(entries, entry)
		byAddr[addr] = entry
	}
	if len(entries) == 0 {
		return nil, ErrNoRelaysConfigured
	}

	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = DefaultProbeInterval
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = DefaultProbeTimeout
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = DefaultFailureThreshold
	}
	if cfg.BaseCooldown <= 0 {
		cfg.BaseCooldown = DefaultBaseCooldown
	}
	if cfg.MaxCooldown <= 0 {
		cfg.MaxCooldown = DefaultMaxCooldown
	}
	if cfg.MaxCooldown < cfg.BaseCooldown {
		cfg.MaxCooldown = cfg.BaseCooldown
	}

	return &RelayPool{
		priv:             cfg.PrivateKey,
		localID:          cfg.LocalID,
		probeInterval:    cfg.ProbeInterval,
		probeTimeout:     cfg.ProbeTimeout,
		failureThreshold: cfg.FailureThreshold,
		baseCooldown:     cfg.BaseCooldown,
		maxCooldown:      cfg.MaxCooldown,
		onFailover:       cfg.OnFailover,
		entries:          entries,
		byAddr:           byAddr,
		activeIdx:        -1,
		done:             make(chan struct{}),
		incomingCh:       make(chan poolIncoming, 64),
		disconnectCh:     make(chan uint64, 8),
	}, nil
}

func ProbeRelay(ctx context.Context, addr string, timeout time.Duration) (time.Duration, error) {
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return 0, fmt.Errorf("relay: probe dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	stopCancel := context.AfterFunc(probeCtx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	if d, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	if _, err := conn.Write([]byte{MsgPing}); err != nil {
		return 0, fmt.Errorf("relay: probe write %s: %w", addr, err)
	}

	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return 0, fmt.Errorf("relay: probe read %s: %w", addr, err)
	}
	switch resp[0] {
	case MsgPong:
		return time.Since(start), nil
	case MsgError:
		// Older relay servers reject MsgPing with MsgError, still proving liveness.
		_, _ = readErrorMsgBody(conn)
		return time.Since(start), nil
	default:
		return 0, fmt.Errorf("relay: probe unexpected response 0x%02x from %s", resp[0], addr)
	}
}

func (p *RelayPool) Started() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.started
}

func (p *RelayPool) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.started || p.starting {
		p.mu.Unlock()
		return errors.New("relay: pool already started")
	}
	if p.closed {
		p.mu.Unlock()
		return ErrClientClosed
	}
	poolCtx, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	p.starting = true
	p.mu.Unlock()

	if err := p.connectFirstAvailable(poolCtx, -1); err != nil {
		cancel()
		p.mu.Lock()
		p.starting = false
		p.cancel = nil
		p.mu.Unlock()
		return err
	}

	p.mu.Lock()
	p.starting = false
	if p.closed {
		p.mu.Unlock()
		cancel()
		return ErrClientClosed
	}
	p.started = true
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.monitorLoop(poolCtx)
	}()
	p.mu.Unlock()

	return nil
}

func (p *RelayPool) connectFirstAvailable(ctx context.Context, excludeIdx int) error {
	p.failoverMu.Lock()
	defer p.failoverMu.Unlock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ErrClientClosed
	}
	order := p.candidateOrderLocked(excludeIdx, time.Now())
	p.mu.Unlock()

	var lastErr error
	for _, idx := range order {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := p.activateRelayLocked(ctx, idx); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	if lastErr != nil {
		return fmt.Errorf("%w: %w", ErrNoHealthyRelays, lastErr)
	}
	return ErrNoHealthyRelays
}

func (p *RelayPool) notifyClientDisconnect(c *Client) {
	p.mu.Lock()
	if p.closed || p.activeClient != c {
		p.mu.Unlock()
		return
	}
	gen := p.activeGen
	p.mu.Unlock()

	select {
	case p.disconnectCh <- gen:
	default:
	}
}

func (p *RelayPool) activateRelayLocked(ctx context.Context, idx int) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ErrClientClosed
	}
	addr := p.entries[idx].addr
	p.mu.Unlock()

	regCtx, cancel := context.WithTimeout(ctx, p.probeTimeout)
	defer cancel()

	client := NewClient(addr, p.priv, p.localID)
	client.SetOnDisconnect(func() {
		p.notifyClientDisconnect(client)
	})
	start := time.Now()
	if err := client.Register(regCtx); err != nil {
		_ = client.Close()
		p.mu.Lock()
		p.recordFailureLocked(idx, err, time.Now())
		p.mu.Unlock()
		return err
	}
	rtt := time.Since(start)

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = client.Close()
		return ErrClientClosed
	}

	var prevAddr string
	if p.activeIdx >= 0 && p.activeIdx < len(p.entries) {
		prevAddr = p.entries[p.activeIdx].addr
	}
	oldClient := p.activeClient

	p.activeGen++
	gen := p.activeGen
	p.activeIdx = idx
	p.activeClient = client
	p.recordSuccessLocked(idx, rtt, time.Now())

	failedOver := prevAddr != "" && prevAddr != addr
	if failedOver {
		p.failoverCount++
	}
	onFailover := p.onFailover

	p.wg.Add(1)
	go func(c *Client, rAddr string) {
		defer p.wg.Done()
		p.forwardIncoming(c, rAddr)
	}(client, addr)
	p.mu.Unlock()

	// Catch disconnects that occurred between Register and activeClient assignment.
	if !client.Connected() {
		select {
		case p.disconnectCh <- gen:
		default:
		}
	}

	if oldClient != nil {
		_ = oldClient.Close()
	}
	if failedOver && onFailover != nil {
		onFailover(prevAddr, addr)
	}
	return nil
}

func (p *RelayPool) forwardIncoming(c *Client, relayAddr string) {
	for {
		conn, srcID, err := c.Accept()
		if err != nil {
			return
		}
		select {
		case p.incomingCh <- poolIncoming{conn: conn, sourceID: srcID, relayAddr: relayAddr}:
		case <-p.done:
			_ = conn.Close()
			return
		}
	}
}

func (p *RelayPool) monitorLoop(ctx context.Context) {
	// Populate initial RTT/health for standby relays without delaying Start.
	p.probeStandbyRelays(ctx)

	ticker := time.NewTicker(p.probeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-p.done:
			return
		case gen := <-p.disconnectCh:
			p.handleActiveDisconnect(ctx, gen)
		case <-ticker.C:
			p.ProbeNow(ctx)
		}
	}
}

func (p *RelayPool) handleActiveDisconnect(ctx context.Context, gen uint64) {
	p.mu.Lock()
	if p.closed || gen != p.activeGen {
		p.mu.Unlock()
		return
	}
	failedIdx := p.activeIdx
	oldClient := p.activeClient
	p.activeClient = nil
	if failedIdx >= 0 && failedIdx < len(p.entries) {
		p.recordFailureLocked(failedIdx, errors.New("active relay connection dropped"), time.Now())
	}
	p.mu.Unlock()

	if oldClient != nil {
		_ = oldClient.Close()
	}
	_ = p.connectFirstAvailable(ctx, failedIdx)
}

func (p *RelayPool) probeStandbyRelays(ctx context.Context) {
	p.mu.Lock()
	activeIdx := p.activeIdx
	targets := make([]int, 0, len(p.entries))
	for i := range p.entries {
		if i != activeIdx {
			targets = append(targets, i)
		}
	}
	p.mu.Unlock()

	for _, idx := range targets {
		if ctx.Err() != nil {
			return
		}
		p.probeEntry(ctx, idx)
	}
}

func (p *RelayPool) ProbeNow(ctx context.Context) {
	now := time.Now()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	activeIdx := p.activeIdx
	indices := make([]int, 0, len(p.entries))
	for i, e := range p.entries {
		// Always probe active relay; probe non-active relays once cooldown expires.
		if i == activeIdx || now.After(e.cooldownUntil) || e.cooldownUntil.IsZero() {
			indices = append(indices, i)
		}
	}
	p.mu.Unlock()

	for _, idx := range indices {
		if ctx.Err() != nil {
			return
		}
		p.probeEntry(ctx, idx)
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	needFailover := false
	excludeIdx := -1
	if p.activeClient == nil || !p.activeClient.Connected() {
		needFailover = true
		excludeIdx = p.activeIdx
	} else if p.activeIdx >= 0 && p.activeIdx < len(p.entries) {
		activeEntry := p.entries[p.activeIdx]
		if !activeEntry.healthy && activeEntry.consecutiveFailures >= p.failureThreshold {
			needFailover = true
			excludeIdx = p.activeIdx
		}
	}
	p.mu.Unlock()

	if needFailover {
		_ = p.connectFirstAvailable(ctx, excludeIdx)
	}
}

func (p *RelayPool) probeEntry(ctx context.Context, idx int) {
	p.mu.Lock()
	if p.closed || idx < 0 || idx >= len(p.entries) {
		p.mu.Unlock()
		return
	}
	addr := p.entries[idx].addr
	p.mu.Unlock()

	rtt, err := ProbeRelay(ctx, addr, p.probeTimeout)
	now := time.Now()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	if err != nil {
		p.recordFailureLocked(idx, err, now)
	} else {
		p.recordSuccessLocked(idx, rtt, now)
	}
	p.mu.Unlock()
}

func (p *RelayPool) recordSuccessLocked(idx int, rtt time.Duration, now time.Time) {
	e := p.entries[idx]
	e.healthy = true
	e.rttMs = float64(rtt.Microseconds()) / 1000.0
	e.consecutiveFailures = 0
	e.lastChecked = now.UTC()
	e.cooldownUntil = time.Time{}
	e.lastError = ""
}

func (p *RelayPool) recordFailureLocked(idx int, err error, now time.Time) {
	e := p.entries[idx]
	e.healthy = false
	e.consecutiveFailures++
	e.lastChecked = now.UTC()
	e.cooldownUntil = now.Add(p.cooldownDuration(e.consecutiveFailures))
	if err != nil {
		e.lastError = err.Error()
	}
}

func (p *RelayPool) cooldownDuration(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	shift := failures - 1
	if shift > 10 {
		shift = 10
	}
	d := p.baseCooldown << shift
	if d <= 0 || d > p.maxCooldown {
		return p.maxCooldown
	}
	return d
}

func (p *RelayPool) candidateOrderLocked(excludeIdx int, now time.Time) []int {
	var healthy, unchecked, recovered, cooling []int
	for i, e := range p.entries {
		if i == excludeIdx {
			continue
		}
		inCooldown := !e.cooldownUntil.IsZero() && now.Before(e.cooldownUntil)
		switch {
		case e.healthy && !inCooldown:
			healthy = append(healthy, i)
		case e.consecutiveFailures == 0 && !inCooldown:
			unchecked = append(unchecked, i)
		case !inCooldown:
			recovered = append(recovered, i)
		default:
			cooling = append(cooling, i)
		}
	}

	sort.Slice(healthy, func(a, b int) bool {
		ea, eb := p.entries[healthy[a]], p.entries[healthy[b]]
		if ea.rttMs > 0 && eb.rttMs > 0 && ea.rttMs != eb.rttMs {
			return ea.rttMs < eb.rttMs
		}
		return ea.index < eb.index
	})
	sort.Slice(recovered, func(a, b int) bool {
		ea, eb := p.entries[recovered[a]], p.entries[recovered[b]]
		if ea.consecutiveFailures != eb.consecutiveFailures {
			return ea.consecutiveFailures < eb.consecutiveFailures
		}
		return ea.index < eb.index
	})
	sort.Slice(cooling, func(a, b int) bool {
		ea, eb := p.entries[cooling[a]], p.entries[cooling[b]]
		if !ea.cooldownUntil.Equal(eb.cooldownUntil) {
			return ea.cooldownUntil.Before(eb.cooldownUntil)
		}
		return ea.index < eb.index
	})

	out := make([]int, 0, len(p.entries))
	out = append(out, healthy...)
	out = append(out, unchecked...)
	out = append(out, recovered...)
	out = append(out, cooling...)
	if excludeIdx >= 0 && excludeIdx < len(p.entries) {
		out = append(out, excludeIdx)
	}
	return out
}

func (p *RelayPool) Accept() (net.Conn, types.ADNLID, string, error) {
	select {
	case inc := <-p.incomingCh:
		return inc.conn, inc.sourceID, inc.relayAddr, nil
	case <-p.done:
		return nil, types.ADNLID{}, "", ErrClientClosed
	}
}

func (p *RelayPool) DialVia(ctx context.Context, relayAddr string, targetID types.ADNLID) (net.Conn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, ErrClientClosed
	}
	var activeClient *Client
	if p.activeIdx >= 0 && p.activeIdx < len(p.entries) && p.entries[p.activeIdx].addr == relayAddr {
		activeClient = p.activeClient
	}
	p.mu.Unlock()

	var (
		conn net.Conn
		err  error
	)
	if activeClient != nil {
		conn, err = activeClient.DialPeer(ctx, targetID)
	} else {
		tmp := NewClient(relayAddr, p.priv, p.localID)
		defer func() { _ = tmp.Close() }()
		conn, err = tmp.DialPeer(ctx, targetID)
	}
	return conn, err
}

func (p *RelayPool) DialPeer(ctx context.Context, targetID types.ADNLID) (net.Conn, string, error) {
	relays := p.HealthyRelays()
	if len(relays) == 0 {
		p.mu.Lock()
		for _, e := range p.entries {
			relays = append(relays, e.addr)
		}
		p.mu.Unlock()
	}

	var lastErr error
	for _, addr := range relays {
		conn, err := p.DialVia(ctx, addr, targetID)
		if err == nil {
			return conn, addr, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, "", lastErr
	}
	return nil, "", ErrNoHealthyRelays
}

func (p *RelayPool) ActiveRelay() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.activeIdx < 0 || p.activeIdx >= len(p.entries) || p.activeClient == nil {
		return ""
	}
	return p.entries[p.activeIdx].addr
}

func (p *RelayPool) HealthyRelays() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	var (
		activeAddr string
		others     []*relayEntry
	)
	if p.activeIdx >= 0 && p.activeIdx < len(p.entries) && p.activeClient != nil && p.entries[p.activeIdx].healthy {
		activeAddr = p.entries[p.activeIdx].addr
	}
	for i, e := range p.entries {
		if i == p.activeIdx && activeAddr != "" {
			continue
		}
		if e.healthy {
			others = append(others, e)
		}
	}
	sort.Slice(others, func(i, j int) bool {
		if others[i].rttMs > 0 && others[j].rttMs > 0 && others[i].rttMs != others[j].rttMs {
			return others[i].rttMs < others[j].rttMs
		}
		return others[i].index < others[j].index
	})

	out := make([]string, 0, len(others)+1)
	if activeAddr != "" {
		out = append(out, activeAddr)
	}
	for _, e := range others {
		out = append(out, e.addr)
	}
	return out
}

func (p *RelayPool) Stats() PoolStats {
	p.mu.Lock()
	defer p.mu.Unlock()

	relays := make([]RelayHealth, len(p.entries))
	healthyCount := 0
	activeRelay := ""
	for i, e := range p.entries {
		isActive := i == p.activeIdx && p.activeClient != nil
		if isActive {
			activeRelay = e.addr
		}
		if e.healthy {
			healthyCount++
		}
		relays[i] = RelayHealth{
			Addr:                e.addr,
			Healthy:             e.healthy,
			Active:              isActive,
			RTTMs:               e.rttMs,
			ConsecutiveFailures: e.consecutiveFailures,
			LastChecked:         e.lastChecked,
			CooldownUntil:       e.cooldownUntil,
			LastError:           e.lastError,
		}
	}

	return PoolStats{
		ActiveRelay:   activeRelay,
		HealthyCount:  healthyCount,
		TotalCount:    len(p.entries),
		FailoverCount: p.failoverCount,
		Relays:        relays,
	}
}

func (p *RelayPool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	cancel := p.cancel
	client := p.activeClient
	p.activeClient = nil
	close(p.done)
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if client != nil {
		err = client.Close()
	}

	p.wg.Wait()

	for {
		select {
		case inc := <-p.incomingCh:
			_ = inc.Close()
		default:
			return err
		}
	}
}

func (inc poolIncoming) Close() error {
	if inc.conn != nil {
		return inc.conn.Close()
	}
	return nil
}
