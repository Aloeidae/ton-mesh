package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Aloeidae/ton-mesh/pkg/types"
)

const halfCloseTimeout = 30 * time.Second

// ResolvePeer resolves .adnl, hex ADNL ID, mesh IP, or .ton name.
func ResolvePeer(ctx context.Context, resolver types.DNSResolver, host string) (types.ADNLID, error) {
	clean := strings.TrimSpace(host)
	clean = strings.TrimSuffix(clean, ".")
	if clean == "" {
		return types.ADNLID{}, errors.New("proxy: empty target host")
	}

	lower := strings.ToLower(clean)
	if strings.HasSuffix(lower, ".adnl") {
		rawHex := strings.TrimSuffix(lower, ".adnl")
		if id, err := types.ParseADNLID(rawHex); err == nil {
			return id, nil
		}
	}

	if id, err := types.ParseADNLID(clean); err == nil {
		return id, nil
	}

	if resolver == nil {
		return types.ADNLID{}, fmt.Errorf("proxy: cannot resolve %q without DNSResolver", host)
	}

	if ip, err := netip.ParseAddr(clean); err == nil {
		id, _, err := resolver.ResolveIP(ctx, ip)
		if err != nil {
			return types.ADNLID{}, fmt.Errorf("proxy: resolve mesh IP %s: %w", ip, err)
		}
		return id, nil
	}

	id, _, err := resolver.ResolveName(ctx, clean)
	if err != nil {
		return types.ADNLID{}, fmt.Errorf("proxy: resolve mesh name %q: %w", clean, err)
	}
	return id, nil
}

func spliceConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
				_ = dst.SetReadDeadline(time.Now().Add(halfCloseTimeout))
				return
			}
		}
		_ = dst.Close()
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}
