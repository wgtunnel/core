// Package ddr upgrades plain DNS to the encrypted resolver the plain one
// designates, using Discovery of Designated Resolvers (RFC 9462).
//
// The plain resolvers are asked for _dns.resolver.arpa SVCB. Every
// designation that connects and passes the RFC's certificate check goes into
// a list ordered by the resolver's place in the tunnel's DNS line, then by
// SVCB priority. Queries use the first and move down the list on failure;
// rediscovery moves them back up. With none, queries stay on plain DNS to the
// same resolvers, which is what they would have used without this transport.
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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	// maxFastProbes bounds the designations tried before the first answer is
	// used, maxProbes those checked for the full list.
	maxFastProbes = 3
	maxProbes     = 16
	probeParallel = 4
	// maxFailures is how many queries in a row may fail on every server of
	// the list before discovery runs again.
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
	// Resolvers are asked for designations. Their order is the order of
	// preference, as in the tunnel's DNS line.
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
	// OnChange, when set, is called after the server in use changes.
	OnChange func()

	// validNames are designated names seen with a certificate valid for them.
	validNames sync.Map

	mu       sync.Mutex
	cur      *selection
	ready    chan struct{} // closed once a first selection exists
	running  bool
	failures int
	closed   bool
	cancel   context.CancelFunc
	now      func() time.Time
}

// candidate is one designated resolver at one address, checked to work.
type candidate struct {
	d  Designation
	up transport.Transport
}

// selection is the outcome of one discovery: the working designated
// resolvers, most preferred first. Queries stay on the one at cur and move
// down the list when it fails, discovery moves them back up. An empty list
// means plain DNS.
type selection struct {
	ups     []*candidate
	cur     atomic.Int32
	expires time.Time
	// offered is every designation considered, to notice when it changes.
	offered []Designation
	// answered is false when no plain resolver could be asked.
	answered bool
	// unreachable are the resolvers that did not answer the discovery.
	unreachable []netip.Addr
	// onMove is called after a failover moved cur.
	onMove func()
}

func (s *selection) current() *candidate {
	if len(s.ups) == 0 {
		return nil
	}
	return s.ups[s.cur.Load()]
}

// exchange tries the servers of the list from the current one on, and stays
// on the first that answers.
func (s *selection) exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	n := len(s.ups)
	start := int(s.cur.Load())
	var lastErr error
	for k := range n {
		i := (start + k) % n
		actx, cancel := transport.PerAttemptContext(ctx, n-k)
		resp, err := s.ups[i].up.Exchange(actx, msg)
		cancel()
		if err == nil {
			if i != start && s.cur.CompareAndSwap(int32(start), int32(i)) {
				log.Debug(tag, "%s failed, moved to %s", s.ups[start].d, s.ups[i].d)
				if s.onMove != nil {
					s.onMove()
				}
			}
			return resp, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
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
	if len(sel.ups) == 0 {
		if t.pinned() {
			return nil, fmt.Errorf("ddr: no usable designated resolver named %s", t.ServerName)
		}
		return t.Fallback.Exchange(ctx, msg)
	}
	resp, err := sel.exchange(ctx, msg)
	t.report(sel, err)
	return resp, err
}

// selection returns the current one. The first caller starts discovery and
// waits for its first usable result, so nothing is sent in plain before the
// answer is known. Later discoveries run in the background behind it.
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
	ready := t.ready
	t.mu.Unlock()

	select {
	case <-ready:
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
	if t.running {
		return
	}
	t.running = true
	if t.cur == nil && t.ready == nil {
		t.ready = make(chan struct{})
	}
	ctx, cancel := context.WithTimeout(context.Background(), discoverTimeout)
	t.cancel = cancel
	prev := t.cur
	// After repeated failures every server has to prove itself again.
	recheck := t.failures >= maxFailures

	go func() {
		defer cancel()
		t.discover(ctx, prev, recheck)
		t.mu.Lock()
		t.running = false
		t.mu.Unlock()
	}()
}

// publish makes next the current selection and closes the transports of the
// one it replaces that next does not carry over.
func (t *Transport) publish(next *selection) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		closeAll(next.ups, nil)
		return
	}
	prev := t.cur
	next.onMove = t.changed
	t.cur = next
	t.failures = 0
	if t.ready != nil {
		close(t.ready)
		t.ready = nil
	}
	t.mu.Unlock()
	if prev != nil {
		closeAll(prev.ups, next.ups)
	}
	t.changed()
}

func (t *Transport) changed() {
	if t.OnChange != nil {
		t.OnChange()
	}
}

// closeAll closes the transports in ups that keep does not hold.
func closeAll(ups, keep []*candidate) {
	for _, c := range ups {
		if !slices.ContainsFunc(keep, func(k *candidate) bool { return k.up == c.up }) {
			_ = c.up.Close()
		}
	}
}

// report counts queries that failed on every server, enough of them in a row
// expire the selection.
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

// discover asks all resolvers at once. On a first run, the first designation
// that works is used as soon as it is found. Then every designation offered
// is checked and the working ones become the list, in order of preference:
// the resolver's place in the DNS line first, then the SVCB priority within
// what that resolver published.
func (t *Transport) discover(ctx context.Context, prev *selection, recheck bool) {
	type answer struct {
		idx   int
		found []Designation
		ttl   time.Duration
		err   error
	}
	qctx, cancelQueries := context.WithTimeout(ctx, queryTimeout)
	defer cancelQueries()
	answers := make(chan answer, len(t.Resolvers))
	for i, r := range t.Resolvers {
		go func() {
			found, ttl, err := discover(qctx, r.Plain, r.Addr)
			answers <- answer{i, found, ttl, err}
		}()
	}

	// Transports already working, kept so their connections are reused.
	known := make(map[Designation]transport.Transport)
	if prev != nil {
		for _, c := range prev.ups {
			known[t.key(c.d)] = c.up
		}
	}
	// checked holds the designations probed in this run, nil when unusable.
	// Probes run concurrently, see checkAll.
	var checkedMu sync.Mutex
	checked := make(map[Designation]transport.Transport)
	check := func(d Designation) transport.Transport {
		k := t.key(d)
		checkedMu.Lock()
		up, ok := checked[k]
		checkedMu.Unlock()
		if ok {
			return up
		}
		up = known[k]
		if up == nil {
			up = t.upstream(d)
		}
		pctx, cancel := context.WithTimeout(ctx, probeTimeout)
		err := probe(pctx, up)
		cancel()
		if err != nil {
			log.Debug(tag, "%s not usable: %v", d, err)
			if known[k] == nil {
				_ = up.Close()
			}
			up = nil
		}
		checkedMu.Lock()
		checked[k] = up
		checkedMu.Unlock()
		return up
	}

	var (
		byResolver = make([][]Designation, len(t.Resolvers))
		ttl        time.Duration
		answered   bool
		fast       = prev == nil
		fastUp     transport.Transport
		answeredBy = make([]bool, len(t.Resolvers))
	)
	for range t.Resolvers {
		var a answer
		select {
		case a = <-answers:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		if a.err != nil {
			log.Debug(tag, "resolver %s: %v", t.Resolvers[a.idx].Addr, a.err)
			continue
		}
		answered = true
		answeredBy[a.idx] = true
		byResolver[a.idx] = t.accepted(a.found)
		if a.ttl > 0 && (ttl == 0 || a.ttl < ttl) {
			ttl = a.ttl
		}
		if !fast {
			continue
		}
		// Nothing resolves yet: use the first designation that works now,
		// the list below settles on the preferred one.
		for i, d := range byResolver[a.idx] {
			if i == maxFastProbes {
				break
			}
			if up := check(d); up != nil {
				log.Debug(tag, "using %s (%s) while the others are checked", d, t.mode(d))
				t.publish(&selection{
					ups:      []*candidate{{d, up}},
					expires:  t.now().Add(discoverTimeout),
					answered: true,
				})
				fast = false
				fastUp = up
				break
			}
		}
	}

	var offered []Designation
	for _, ds := range byResolver {
		for _, d := range ds {
			if !slices.ContainsFunc(offered, func(o Designation) bool { return t.key(o) == t.key(d) }) {
				offered = append(offered, d)
			}
		}
	}
	expires := t.now().Add(min(max(ttl, minTTL), maxTTL))

	var unreachable []netip.Addr
	if answered {
		for i, ok := range answeredBy {
			if !ok {
				unreachable = append(unreachable, t.Resolvers[i].Addr)
			}
		}
	}

	// The same offer, still on its preferred server: nothing to re-check.
	if prev != nil && !recheck && len(prev.ups) > 0 && prev.cur.Load() == 0 && slices.Equal(prev.offered, offered) {
		next := &selection{ups: prev.ups, expires: expires, offered: offered, answered: true, unreachable: unreachable}
		t.publish(next)
		return
	}

	if len(offered) > maxProbes {
		offered = offered[:maxProbes]
	}
	ups := t.checkAll(offered, check)
	// Working transports left out of the list. Ones the previous selection
	// or the early one held are closed when the new one replaces them.
	defer func() {
		for d, up := range checked {
			if up != nil && up != fastUp && known[d] == nil &&
				!slices.ContainsFunc(ups, func(c *candidate) bool { return c.up == up }) {
				_ = up.Close()
			}
		}
	}()

	if len(ups) > 0 {
		log.Debug(tag, "using %s (%s), designated by %s, %d more in reserve", ups[0].d, t.mode(ups[0].d), ups[0].d.Resolver, len(ups)-1)
		t.publish(&selection{ups: ups, expires: expires, offered: offered, answered: true, unreachable: unreachable})
		return
	}

	outcome := "staying on plain DNS"
	if t.pinned() {
		outcome = "DNS fails until " + t.ServerName + " is designated"
	}
	switch {
	case !answered:
		log.Debug(tag, "no resolver answered, retry in %s", unreachableRetry)
		t.publish(&selection{expires: t.now().Add(unreachableRetry)})
	case t.pinned():
		log.Debug(tag, "no usable designated resolver (%d offered), %s, retry in %s", len(offered), outcome, retryAfter)
		t.publish(&selection{expires: t.now().Add(retryAfter), offered: offered, answered: true, unreachable: unreachable})
	default:
		log.Debug(tag, "no usable designated resolver (%d offered), %s", len(offered), outcome)
		t.publish(&selection{expires: t.now().Add(noneTTL), offered: offered, answered: true, unreachable: unreachable})
	}
}

// checkAll probes the designations a few at a time and returns the working
// ones in the order given.
func (t *Transport) checkAll(ds []Designation, check func(Designation) transport.Transport) []*candidate {
	results := make([]transport.Transport, len(ds))
	sem := make(chan struct{}, probeParallel)
	var wg sync.WaitGroup
	for i, d := range ds {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = check(d)
		}()
	}
	wg.Wait()
	var ups []*candidate
	for i, up := range results {
		if up != nil {
			ups = append(ups, &candidate{ds[i], up})
		}
	}
	return ups
}

func (t *Transport) pinned() bool { return t.ServerName != "" }

// key identifies a designation for checking. With an expected name the
// designating resolver plays no part in the check, so the same server
// offered by several resolvers is one entry.
func (t *Transport) key(d Designation) Designation {
	if t.pinned() {
		d.Resolver = netip.Addr{}
	}
	return d
}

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
// QueryTimeout is the current server's lookup time, at least the default so
// that failing over to the next server keeps a fair share of it.
func (t *Transport) QueryTimeout() time.Duration {
	t.mu.Lock()
	cur := t.cur
	t.mu.Unlock()
	if cur != nil {
		if c := cur.current(); c != nil {
			return max(transport.QueryTimeout(c.up), transport.DefaultQueryTimeout)
		}
	}
	return transport.DefaultQueryTimeout
}

func (t *Transport) Upstream() status.Upstream {
	t.mu.Lock()
	cur := t.cur
	t.mu.Unlock()

	if cur == nil {
		return status.Upstream{Discovery: "pending"}
	}
	if c := cur.current(); c != nil {
		up := status.Upstream{
			Protocol:  c.d.Proto,
			Server:    c.d.Target,
			Address:   c.d.Addr.String(),
			Security:  status.Authenticated,
			Discovery: t.mode(c.d),
		}
		if up.Discovery == "opportunistic" {
			up.Security = status.Opportunistic
		}
		return up
	}
	up := status.Upstream{Discovery: "none"}
	switch {
	case !cur.answered:
		up.Discovery = "unreachable"
	case t.pinned():
		// Not offered, or offered without a certificate valid for the name.
		up.Discovery = "expected_name_unavailable"
		up.Server = t.ServerName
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
		up.TLSConfig = tlsConfig(d, t.RootCAs, t.pinned(), t.nameValid(d.Target))
		return up
	}
	up := doh.New([]string{"https://" + d.Addr.String() + d.Path}, d.Target)
	up.DialContext = t.dial
	up.TLSConfig = tlsConfig(d, t.RootCAs, t.pinned(), t.nameValid(d.Target))
	return up
}

// nameValid records that name was seen with a certificate valid for it.
func (t *Transport) nameValid(name string) func() {
	return func() {
		if _, seen := t.validNames.LoadOrStore(name, true); !seen {
			t.changed()
		}
	}
}

// Hints reports what the user could change: an expected server name that
// would verify the server in use, and tunnel DNS servers that do not answer.
func (t *Transport) Hints() []status.Hint {
	t.mu.Lock()
	cur := t.cur
	t.mu.Unlock()
	if cur == nil {
		return nil
	}
	var hints []status.Hint
	if c := cur.current(); c != nil && !t.pinned() {
		if _, ok := t.validNames.Load(c.d.Target); ok {
			hints = append(hints, status.Hint{Code: status.HintExpectedNameAvailable, Value: c.d.Target})
		}
	}
	for _, a := range cur.unreachable {
		hints = append(hints, status.Hint{Code: status.HintResolverUnreachable, Value: a.String()})
	}
	return hints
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
	if t.ready != nil {
		close(t.ready)
		t.ready = nil
	}
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if cur != nil {
		closeAll(cur.ups, nil)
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
