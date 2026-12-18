package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func waitPoolCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func TestRelayPoolValidationAndInitialFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	priv, id := genTestIdentity(t)

	if _, err := NewRelayPool(PoolConfig{PrivateKey: priv, LocalID: id}); err == nil {
		t.Fatal("expected error for empty relay address list")
	}

	// Reserve and immediately close a local port to get a dead relay address.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead port: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	liveSrv := NewServer("127.0.0.1:0")
	if err := liveSrv.Start(ctx); err != nil {
		t.Fatalf("start live relay: %v", err)
	}
	defer func() { _ = liveSrv.Close() }()

	pool, err := NewRelayPool(PoolConfig{
		Addrs:         []string{deadAddr, liveSrv.Addr(), liveSrv.Addr()},
		PrivateKey:    priv,
		LocalID:       id,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  500 * time.Millisecond,
		BaseCooldown:  50 * time.Millisecond,
		MaxCooldown:   200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRelayPool: %v", err)
	}
	defer func() { _ = pool.Close() }()

	if d := pool.cooldownDuration(1); d != 50*time.Millisecond {
		t.Fatalf("cooldown(1) = %v, want 50ms", d)
	}
	if d := pool.cooldownDuration(2); d != 100*time.Millisecond {
		t.Fatalf("cooldown(2) = %v, want 100ms", d)
	}
	if d := pool.cooldownDuration(5); d != 200*time.Millisecond {
		t.Fatalf("cooldown(5) = %v, want capped 200ms", d)
	}

	if err := pool.Start(ctx); err != nil {
		t.Fatalf("pool.Start: %v", err)
	}

	st := pool.Stats()
	if st.TotalCount != 2 {
		t.Fatalf("TotalCount = %d, want 2 (deduplicated)", st.TotalCount)
	}
	if st.ActiveRelay != liveSrv.Addr() {
		t.Fatalf("ActiveRelay = %q, want %q", st.ActiveRelay, liveSrv.Addr())
	}
	if st.HealthyCount != 1 {
		t.Fatalf("HealthyCount = %d, want 1", st.HealthyCount)
	}
	if st.Relays[0].Healthy || st.Relays[0].ConsecutiveFailures < 1 || st.Relays[0].CooldownUntil.IsZero() {
		t.Fatalf("expected dead relay entry to record failure and cooldown: %+v", st.Relays[0])
	}
	if !st.Relays[1].Healthy || !st.Relays[1].Active {
		t.Fatalf("expected live relay entry to be healthy and active: %+v", st.Relays[1])
	}
}

func TestRelayPoolAutomaticFailoverOnServerCrash(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv1 := NewServer("127.0.0.1:0")
	if err := srv1.Start(ctx); err != nil {
		t.Fatalf("start relay 1: %v", err)
	}
	defer func() { _ = srv1.Close() }()

	srv2 := NewServer("127.0.0.1:0")
	if err := srv2.Start(ctx); err != nil {
		t.Fatalf("start relay 2: %v", err)
	}
	defer func() { _ = srv2.Close() }()

	privA, idA := genTestIdentity(t)
	privB, idB := genTestIdentity(t)

	var (
		mu         sync.Mutex
		failoversA [][2]string
		failoversB [][2]string
	)

	addrs := []string{srv1.Addr(), srv2.Addr()}
	poolA, err := NewRelayPool(PoolConfig{
		Addrs:         addrs,
		PrivateKey:    privA,
		LocalID:       idA,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  500 * time.Millisecond,
		BaseCooldown:  50 * time.Millisecond,
		MaxCooldown:   250 * time.Millisecond,
		OnFailover: func(from, to string) {
			mu.Lock()
			failoversA = append(failoversA, [2]string{from, to})
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewRelayPool A: %v", err)
	}
	defer func() { _ = poolA.Close() }()

	poolB, err := NewRelayPool(PoolConfig{
		Addrs:         addrs,
		PrivateKey:    privB,
		LocalID:       idB,
		ProbeInterval: 100 * time.Millisecond,
		ProbeTimeout:  500 * time.Millisecond,
		BaseCooldown:  50 * time.Millisecond,
		MaxCooldown:   250 * time.Millisecond,
		OnFailover: func(from, to string) {
			mu.Lock()
			failoversB = append(failoversB, [2]string{from, to})
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewRelayPool B: %v", err)
	}
	defer func() { _ = poolB.Close() }()

	if err := poolA.Start(ctx); err != nil {
		t.Fatalf("start poolA: %v", err)
	}
	if err := poolB.Start(ctx); err != nil {
		t.Fatalf("start poolB: %v", err)
	}

	if got := poolA.ActiveRelay(); got != srv1.Addr() {
		t.Fatalf("poolA initial active = %q, want %q", got, srv1.Addr())
	}
	if got := poolB.ActiveRelay(); got != srv1.Addr() {
		t.Fatalf("poolB initial active = %q, want %q", got, srv1.Addr())
	}

	// Serve incoming bridged echo connections on poolB across failovers.
	echoDone := make(chan struct{})
	go func() {
		defer close(echoDone)
		for {
			conn, _, _, err := poolB.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	roundTrip := func(payload []byte) string {
		conn, usedRelay, err := poolA.DialPeer(ctx, idB)
		if err != nil {
			t.Fatalf("DialPeer(%q): %v", payload, err)
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch: got %q, want %q", got, payload)
		}
		return usedRelay
	}

	if used := roundTrip([]byte("before-failover-via-relay-1")); used != srv1.Addr() {
		t.Fatalf("initial traffic used %q, want relay 1 %q", used, srv1.Addr())
	}

	// Kill relay #1 mid-run and assert automatic failover to relay #2.
	if err := srv1.Close(); err != nil {
		t.Fatalf("close relay 1: %v", err)
	}

	waitPoolCondition(t, 5*time.Second, "both pools fail over to relay 2", func() bool {
		return poolA.ActiveRelay() == srv2.Addr() && poolB.ActiveRelay() == srv2.Addr()
	})

	stA := poolA.Stats()
	if stA.FailoverCount < 1 || stA.ActiveRelay != srv2.Addr() || stA.HealthyCount != 1 {
		t.Fatalf("unexpected poolA stats after failover: %+v", stA)
	}
	if stA.Relays[0].Healthy || stA.Relays[0].ConsecutiveFailures < 1 {
		t.Fatalf("expected relay 1 marked unhealthy in poolA: %+v", stA.Relays[0])
	}

	mu.Lock()
	gotFailA := append([][2]string(nil), failoversA...)
	gotFailB := append([][2]string(nil), failoversB...)
	mu.Unlock()
	if len(gotFailA) == 0 || gotFailA[0] != [2]string{srv1.Addr(), srv2.Addr()} {
		t.Fatalf("unexpected poolA failover callback history: %+v", gotFailA)
	}
	if len(gotFailB) == 0 || gotFailB[0] != [2]string{srv1.Addr(), srv2.Addr()} {
		t.Fatalf("unexpected poolB failover callback history: %+v", gotFailB)
	}

	if used := roundTrip([]byte("after-failover-via-relay-2")); used != srv2.Addr() {
		t.Fatalf("post-failover traffic used %q, want relay 2 %q", used, srv2.Addr())
	}

	_ = poolB.Close()
	<-echoDone
}

func TestRelayPoolProbeRecoveryAfterCooldown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv1 := NewServer("127.0.0.1:0")
	if err := srv1.Start(ctx); err != nil {
		t.Fatalf("start relay 1: %v", err)
	}
	addr1 := srv1.Addr()

	srv2 := NewServer("127.0.0.1:0")
	if err := srv2.Start(ctx); err != nil {
		t.Fatalf("start relay 2: %v", err)
	}
	defer func() { _ = srv2.Close() }()

	priv, id := genTestIdentity(t)
	pool, err := NewRelayPool(PoolConfig{
		Addrs:         []string{addr1, srv2.Addr()},
		PrivateKey:    priv,
		LocalID:       id,
		ProbeInterval: 50 * time.Millisecond,
		ProbeTimeout:  300 * time.Millisecond,
		BaseCooldown:  50 * time.Millisecond,
		MaxCooldown:   100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRelayPool: %v", err)
	}
	defer func() { _ = pool.Close() }()

	if err := pool.Start(ctx); err != nil {
		t.Fatalf("pool.Start: %v", err)
	}

	_ = srv1.Close()
	waitPoolCondition(t, 4*time.Second, "failover to relay 2", func() bool {
		return pool.ActiveRelay() == srv2.Addr()
	})

	// Bring relay 1 back up on the same address and verify probe marks it healthy again.
	srv1Recovered := NewServer(addr1)
	if err := srv1Recovered.Start(ctx); err != nil {
		t.Skipf("port %s busy after close on this OS: %v", addr1, err)
	}
	defer func() { _ = srv1Recovered.Close() }()

	waitPoolCondition(t, 4*time.Second, "relay 1 recovers after cooldown", func() bool {
		st := pool.Stats()
		return st.HealthyCount == 2 && st.Relays[0].Healthy && st.Relays[0].ConsecutiveFailures == 0
	})
}

func TestRelayPoolConcurrentStartGuard(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srv := NewServer("127.0.0.1:0")
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	defer func() { _ = srv.Close() }()

	priv, id := genTestIdentity(t)
	pool, err := NewRelayPool(PoolConfig{
		Addrs:        []string{srv.Addr()},
		PrivateKey:   priv,
		LocalID:      id,
		ProbeTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewRelayPool: %v", err)
	}
	defer func() { _ = pool.Close() }()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- pool.Start(ctx)
		}()
	}
	wg.Wait()
	close(errs)

	okCount := 0
	errCount := 0
	for err := range errs {
		if err == nil {
			okCount++
		} else {
			errCount++
		}
	}
	if okCount != 1 || errCount != 1 {
		t.Fatalf("expected exactly 1 success and 1 already-started error, got ok=%d err=%d", okCount, errCount)
	}
}
