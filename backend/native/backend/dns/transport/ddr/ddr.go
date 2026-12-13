// Package ddr upgrades plain DNS to the encrypted resolver the plain one
// designates, using Discovery of Designated Resolvers (RFC 9462).
//
// The plain resolvers are asked for _dns.resolver.arpa SVCB. The first
// designation that connects and passes the RFC's certificate check carries
// all queries from then on. With none, queries stay on plain DNS to the same
// resolvers, which is what they would have used without this transport.
//
// The designation comes over plain DNS, so the RFC's checks are the only
// thing vouching for it. ServerName replaces them with a name the user
// expects: only that server is accepted, and nothing goes out in plain.
package ddr

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/status"
	"github.com/wgtunnel/backend/dns/transport"
	"github.com/wgtunnel/backend/dns/transport/doh"
	"github.com/wgtunnel/backend/dns/transport/dot"
	"github.com/wgtunnel/backend/log"
)

const tag = "DDR"

const (
	// minTTL and maxTTL bound how long a discovery result is kept.
	minTTL = 1 * time.Minute
	maxTTL = 1 * time.Hour
	// noneTTL is how long "no designated resolver" is kept.
	noneTTL = 5 * time.Minute
	// retryAfter is how soon a pinned server that was not offered is looked
	// for again, as nothing resolves in the meantime.
	retryAfter = 15 * time.Second
	// unreachableRetry is used when no plain resolver answered at all, which
	// is the normal state until the tunnel has finished its handshake.
	unreachableRetry = 2 * time.Second

	discoverTimeout = 15 * time.Second
	queryTimeout    = 3 * time.Second
	probeTimeout    = 2 * time.Second
	// maxProbes bounds the designations tried in one discovery.
	maxProbes = 6
	// maxFailures is how many queries in a row may fail before the
	// designation is checked again.
	maxFailures = 3
)

// DialFunc matches net.Dialer.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Resolver is one plain resolver and a transport that queries only it.
type Resolver struct {
	Addr  netip.Addr
	Plain transport.Transport
}

type Transport struct {
	// Resolvers are asked for designations, in order.
	Resolvers []Resolver
	// Fallback carries queries while there is no designated resolver.
	Fallback transport.Transport
	// Dial connects to the designated resolver.
	Dial DialFunc
	// RootCAs verifies designated resolvers, nil uses the system roots.
	RootCAs *x509.CertPool
	// ServerName, when set, is the only designated resolver accepted. Its
	// certificate must be valid for that name, and there is no plain fallback.
	ServerName string

	mu       sync.Mutex
	cur      *selection
	running  chan struct{} // closed when the discovery in flight ends
	failures int
	closed   bool
	cancel   context.CancelFunc
	now      func() time.Time
}

// selection is the outcome of one discovery. up is nil for plain DNS.
type selection struct {
	d       Designation
	up      transport.Transport
	expires time.Time
	// answered is false when no plain resolver could be asked.
	answered bool
}

func New(resolvers []Resolver, fallback transport.Transport, dial DialFunc) *Transport {
	return &Transport{Resolvers: resolvers, Fallback: fallback, Dial: dial, now: time.Now}
}

func (t *Transport) Type() string { return "ddr" }

func (t *Transport) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	sel, err := t.selection(ctx)
	if err != nil {
		return nil, err
	}
	if sel.up == nil {
		if t.pinned() {
			return nil, fmt.Errorf("ddr: no usable designated resolver named %s", t.ServerName)
		}
		return t.Fallback.Exchange(ctx, msg)
	}
	resp, err := sel.up.Exchange(ctx, msg)
	t.report(sel, err)
	return resp, err
}

// selection returns the current upstream. The first caller starts discovery
// and everyone waits for it, so nothing is sent in plain before the answer is
// known. Later discoveries run in the background behind the current upstream.
func (t *Transport) selection(ctx context.Context) (*selection, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errors.New("ddr: closed")
	}
	if t.cur != nil {
		if !t.now().Before(t.cur.expires) {
			t.startLocked()
		}
		cur := t.cur
		t.mu.Unlock()
		return cur, nil
	}
	t.startLocked()
	done := t.running
	t.mu.Unlock()

	select {
	case <-done:
	case <-ctx.Done():
		return nil, fmt.Errorf("ddr: discovery: %w", ctx.Err())
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur == nil {
		return nil, errors.New("ddr: closed")
	}
	return t.cur, nil
}

func (t *Transport) startLocked() {
	if t.running != nil {
		return
	}
	done := make(chan struct{})
	t.running = done
	ctx, cancel := context.WithTimeout(context.Background(), discoverTimeout)
	t.cancel = cancel
	prev := t.cur
	// A designation that has been failing has to prove itself again.
	trusted := t.failures < maxFailures

	go func() {
		defer cancel()
		next := t.discover(ctx, prev, trusted)

		t.mu.Lock()
		var drop transport.Transport
		switch {
		case t.closed:
			drop = next.up
		default:
			if prev != nil && prev.up != next.up {
				drop = prev.up
			}
			t.cur = next
			t.failures = 0
		}
		t.running = nil
		t.mu.Unlock()
		close(done)
		if drop != nil {
			_ = drop.Close()
		}
	}()
}

// report counts failed queries, enough of them in a row expire the selection.
func (t *Transport) report(sel *selection, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur != sel {
		return
	}
	if err == nil {
		t.failures = 0
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	t.failures++
	if t.failures >= maxFailures {
		sel.expires = time.Time{}
	}
}

// discover asks all resolvers at once and goes through their answers as they
// arrive, stopping at the first designation that works. A resolver that is
// down or slow then costs nothing once another has delivered.
func (t *Transport) discover(ctx context.Context, prev *selection, trustPrev bool) *selection {
	var (
		offered  int
		probes   int
		answered bool
	)
	type answer struct {
		r     Resolver
		found []Designation
		ttl   time.Duration
		err   error
	}
	qctx, cancelQueries := context.WithTimeout(ctx, queryTimeout)
	defer cancelQueries()
	answers := make(chan answer, len(t.Resolvers))
	for _, r := range t.Resolvers {
		go func() {
			found, ttl, err := discover(qctx, r.Plain, r.Addr)
			answers <- answer{r, found, ttl, err}
		}()
	}
	for range t.Resolvers {
		if ctx.Err() != nil {
			break
		}
		a := <-answers
		r, found, ttl, err := a.r, a.found, a.ttl, a.err
		if err != nil {
			log.Debug(tag, "resolver %s: %v", r.Addr, err)
			continue
		}
		answered = true
		found = t.accepted(found)
		offered += len(found)
		// Designations on the resolver's own address first: they need nothing
		// the plain resolver did not already have. Priority order is kept within.
		sort.SliceStable(found, func(i, j int) bool {
			return found[i].Opportunistic() && !found[j].Opportunistic()
		})
		expires := t.now().Add(min(max(ttl, minTTL), maxTTL))

		if prev != nil && prev.up != nil && trustPrev {
			for _, d := range found {
				if d == prev.d {
					return &selection{d: prev.d, up: prev.up, expires: expires, answered: true}
				}
			}
		}

		for _, d := range found {
			if probes == maxProbes || ctx.Err() != nil {
				break
			}
			probes++
			up := t.upstream(d)
			pctx, cancel := context.WithTimeout(ctx, probeTimeout)
			err := probe(pctx, up)
			cancel()
			if err == nil {
				log.Debug(tag, "using %s (%s), designated by %s", d, t.mode(d), d.Resolver)
				return &selection{d: d, up: up, expires: expires, answered: true}
			}
			log.Debug(tag, "%s not usable: %v", d, err)
			_ = up.Close()
		}
	}

	outcome := "staying on plain DNS"
	if t.pinned() {
		outcome = "DNS fails until " + t.ServerName + " is designated"
	}
	if !answered {
		log.Debug(tag, "no resolver answered, retry in %s", unreachableRetry)
		return &selection{expires: t.now().Add(unreachableRetry)}
	}
	if t.pinned() {
		log.Debug(tag, "no usable designated resolver (%d offered), %s, retry in %s", offered, outcome, retryAfter)
		return &selection{expires: t.now().Add(retryAfter), answered: true}
	}
	log.Debug(tag, "no usable designated resolver (%d offered), %s", offered, outcome)
	return &selection{expires: t.now().Add(noneTTL), answered: true}
}

func (t *Transport) pinned() bool { return t.ServerName != "" }

// accepted drops designations other than the pinned server, if there is one.
func (t *Transport) accepted(found []Designation) []Designation {
	if !t.pinned() {
		return found
	}
	want := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(t.ServerName)), ".")
	out := found[:0]
	for _, d := range found {
		if d.Target == want {
			out = append(out, d)
		}
	}
	return out
}

func (t *Transport) mode(d Designation) string {
	switch {
	case t.pinned():
		return "expected_name"
	case d.Opportunistic():
		return "opportunistic"
	}
	return "verified"
}

// Upstream describes the server in use, for the status shown to the user.
func (t *Transport) Upstream() status.Upstream {
	t.mu.Lock()
	cur := t.cur
	t.mu.Unlock()

	switch {
	case cur == nil:
		return status.Upstream{Discovery: "pending"}
	case cur.up != nil:
		up := status.Upstream{
			Protocol:  cur.d.Proto,
			Server:    cur.d.Target,
			Address:   cur.d.Addr.String(),
			Security:  status.Authenticated,
			Discovery: t.mode(cur.d),
		}
		if up.Discovery == "opportunistic" {
			up.Security = status.Opportunistic
		}
		return up
	}
	up := status.Upstream{Discovery: "none"}
	if !cur.answered {
		up.Discovery = "unreachable"
	}
	if !t.pinned() {
		up.Protocol = "plain"
		up.Security = status.Unencrypted
	}
	return up
}

func (t *Transport) upstream(d Designation) transport.Transport {
	if d.Proto == protoDoT {
		up := dot.New([]string{d.Addr.String()}, d.Target)
		up.DialContext = t.dial
		up.TLSConfig = tlsConfig(d, t.RootCAs, t.pinned())
		return up
	}
	up := doh.New([]string{"https://" + d.Addr.String() + d.Path}, d.Target)
	up.DialContext = t.dial
	up.TLSConfig = tlsConfig(d, t.RootCAs, t.pinned())
	return up
}

func (t *Transport) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if t.Dial != nil {
		return t.Dial(ctx, network, addr)
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

// probe checks that the designated resolver answers DNS at all.
func probe(ctx context.Context, up transport.Transport) error {
	q := new(dns.Msg)
	q.SetQuestion(queryName, dns.TypeSVCB)
	_, err := up.Exchange(ctx, q)
	return err
}

func (t *Transport) Close() error {
	t.mu.Lock()
	t.closed = true
	cur := t.cur
	t.cur = nil
	cancel := t.cancel
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if cur != nil && cur.up != nil {
		_ = cur.up.Close()
	}
	for _, r := range t.Resolvers {
		_ = r.Plain.Close()
	}
	if t.Fallback != nil {
		_ = t.Fallback.Close()
	}
	return nil
}

var _ transport.Transport = (*Transport)(nil)
