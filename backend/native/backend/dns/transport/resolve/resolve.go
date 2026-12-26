// Package resolve provides a dialer that resolves upstream hostnames through a
// dedicated DNS transport instead of the platform resolver.
//
// It exists for encrypted DNS servers whose hostname only resolves on the
// network behind the tunnel (e.g. dns.home.example.com). The hostname is kept
// for TLS SNI and certificate checks, only the address lookup changes.
package resolve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/transport"
	"github.com/wgtunnel/backend/log"
)

const tag = "UpstreamResolver"

const (
	// minTTL avoids hammering the resolver on records with tiny TTLs.
	minTTL = 30 * time.Second
	// maxTTL bounds how long a stale address can survive a server move.
	maxTTL = 1 * time.Hour
	// lookupTimeout bounds one A+AAAA lookup.
	lookupTimeout = 5 * time.Second
)

// DialFunc matches net.Dialer.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type entry struct {
	addrs   []netip.Addr
	expires time.Time
}

// Dialer resolves non-literal hosts via Resolver, then dials each address
// with Dial until one connects. Literal IPs are dialed directly.
type Dialer struct {
	Resolver transport.Transport
	Dial     DialFunc
	// IncludeIPv6 controls whether AAAA records are queried and dialed.
	IncludeIPv6 bool

	mu    sync.Mutex
	cache map[string]entry
	now   func() time.Time
}

func NewDialer(resolver transport.Transport, dial DialFunc, includeIPv6 bool) *Dialer {
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	return &Dialer{
		Resolver:    resolver,
		Dial:        dial,
		IncludeIPv6: includeIPv6,
		cache:       make(map[string]entry),
		now:         time.Now,
	}
}

func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.Dial(ctx, network, addr)
	}

	addrs, err := d.lookup(ctx, host)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for i, ip := range addrs {
		attemptCtx, cancel := transport.PerAttemptContext(ctx, len(addrs)-i)
		c, err := d.Dial(attemptCtx, network, net.JoinHostPort(ip.String(), port))
		cancel()
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	// Addresses may be stale, look up again on the next dial.
	d.forget(host)
	return nil, fmt.Errorf("upstream resolver: dial %s: %w", log.RedactName(host), lastErr)
}

func (d *Dialer) forget(host string) {
	d.mu.Lock()
	delete(d.cache, dns.Fqdn(host))
	d.mu.Unlock()
}

func (d *Dialer) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	name := dns.Fqdn(host)

	d.mu.Lock()
	if e, ok := d.cache[name]; ok && d.now().Before(e.expires) {
		d.mu.Unlock()
		return e.addrs, nil
	}
	d.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	qtypes := []uint16{dns.TypeA}
	if d.IncludeIPv6 {
		qtypes = append(qtypes, dns.TypeAAAA)
	}

	var (
		addrs   []netip.Addr
		ttl     = maxTTL
		errs    []error
		gotResp bool
	)
	for _, qt := range qtypes {
		msg := new(dns.Msg)
		msg.SetQuestion(name, qt)
		msg.RecursionDesired = true
		resp, err := d.Resolver.Exchange(ctx, msg)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		gotResp = true
		if resp.Rcode != dns.RcodeSuccess {
			continue
		}
		for _, rr := range resp.Answer {
			var ip net.IP
			switch v := rr.(type) {
			case *dns.A:
				ip = v.A
			case *dns.AAAA:
				ip = v.AAAA
			default:
				continue
			}
			a, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addrs = append(addrs, a.Unmap())
			if t := time.Duration(rr.Header().Ttl) * time.Second; t < ttl {
				ttl = t
			}
		}
	}

	if len(addrs) == 0 {
		if !gotResp {
			return nil, fmt.Errorf("upstream resolver: lookup %s: %w", log.RedactName(host), errors.Join(errs...))
		}
		return nil, fmt.Errorf("upstream resolver: no addresses for %s", log.RedactName(host))
	}
	ttl = max(ttl, minTTL)

	d.mu.Lock()
	d.cache[name] = entry{addrs: addrs, expires: d.now().Add(ttl)}
	d.mu.Unlock()
	log.Debug(tag, "resolved %s to %d address(es), ttl=%s", log.RedactName(host), len(addrs), ttl)
	return addrs, nil
}
