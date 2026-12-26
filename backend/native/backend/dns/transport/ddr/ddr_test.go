package ddr

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/status"
)

// fakePlain answers from a function and counts queries.
type fakePlain struct {
	mu      sync.Mutex
	answer  func(q *dns.Msg) (*dns.Msg, error)
	queries int
}

func (f *fakePlain) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	f.mu.Lock()
	f.queries++
	answer := f.answer
	f.mu.Unlock()
	return answer(q)
}

func (f *fakePlain) Close() error { return nil }

func (f *fakePlain) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.queries
}

func svcb(t *testing.T, rr string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(rr)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func reply(q *dns.Msg, rrs ...dns.RR) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = rrs
	return m
}

// designating returns a plain resolver that designates the given records and
// answers everything else with marker 192.0.2.53.
func designating(t *testing.T, records ...string) *fakePlain {
	t.Helper()
	var rrs []dns.RR
	for _, r := range records {
		rrs = append(rrs, svcb(t, r))
	}
	return &fakePlain{answer: func(q *dns.Msg) (*dns.Msg, error) {
		if q.Question[0].Qtype == dns.TypeSVCB {
			return reply(q, rrs...), nil
		}
		if q.Question[0].Qtype != dns.TypeA {
			return reply(q), nil
		}
		return reply(q, svcb(t, q.Question[0].Name+" 60 IN A 192.0.2.53")), nil
	}}
}

// dohServer is a DoH server on 127.0.0.1 whose certificate names 127.0.0.1
// and example.com. Answers carry marker 192.0.2.99.
func dohServer(t *testing.T) (*httptest.Server, netip.AddrPort, *atomic.Int32) {
	t.Helper()
	return markedServer(t, viaDoH, nil)
}

// markedServer is dohServer answering with marker, and failing every query
// while down is set.
func markedServer(t *testing.T, marker string, down *atomic.Bool) (*httptest.Server, netip.AddrPort, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down != nil && down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if r.URL.Path != "/dns-query" || q.Unpack(body) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		hits.Add(1)
		a, _ := dns.NewRR(q.Question[0].Name + " 60 IN A " + marker)
		out, _ := reply(q, a).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, netip.MustParseAddrPort(srv.Listener.Addr().String()), &hits
}

func roots(srv *httptest.Server) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(srv.Certificate())
	return p
}

func ask(t *testing.T, tr *Transport) string {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion("host.example.", dns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := tr.Exchange(ctx, q)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	return resp.Answer[0].(*dns.A).A.String()
}

const (
	viaDoH   = "192.0.2.99"
	viaPlain = "192.0.2.53"
)

func newTransport(resolver string, plain *fakePlain, pool *x509.CertPool) *Transport {
	tr := New([]Resolver{{Addr: netip.MustParseAddr(resolver), Plain: plain}}, plain, nil)
	tr.RootCAs = pool
	return tr
}

func TestDiscoverParsesRecords(t *testing.T) {
	plain := designating(t,
		`_dns.resolver.arpa. 60 IN SVCB 1 dns.example. alpn=doq ipv4hint=10.0.0.1`,
		`_dns.resolver.arpa. 300 IN SVCB 3 dns.example. alpn=dot port=8853 ipv6hint=fd00::1`,
		`_dns.resolver.arpa. 120 IN SVCB 2 dns.example. alpn=h3,h2 ipv4hint=10.0.0.1,10.0.0.2 dohpath=/q{?dns}`,
		`_dns.resolver.arpa. 60 IN SVCB 4 dns.example. alpn=h2 ipv4hint=10.0.0.1`,
		`_dns.resolver.arpa. 60 IN SVCB 0 alias.example.`,
	)
	got, ttl, err := discover(context.Background(), plain, netip.MustParseAddr("10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"doh dns.example at 10.0.0.1:443",
		"doh dns.example at 10.0.0.2:443",
		"dot dns.example at [fd00::1]:8853",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("designation %d = %s, want %s", i, got[i], want[i])
		}
	}
	if got[0].Path != "/q" {
		t.Errorf("doh path = %q, want /q", got[0].Path)
	}
	if ttl != 60*time.Second {
		t.Errorf("ttl = %s, want the lowest record ttl", ttl)
	}
	if !got[0].Opportunistic() || got[1].Opportunistic() {
		t.Error("only the designation on the private resolver's own address is opportunistic")
	}
}

func TestDiscoverLooksUpTargetWithoutHints(t *testing.T) {
	plain := designating(t, `_dns.resolver.arpa. 60 IN SVCB 1 dns.example. alpn=dot`)
	got, _, err := discover(context.Background(), plain, netip.MustParseAddr("10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Addr.String() != viaPlain+":853" {
		t.Fatalf("got %v, want the looked up address on port 853", got)
	}
}

func TestOpportunisticSkipsPublicResolver(t *testing.T) {
	d := Designation{Addr: netip.MustParseAddrPort("8.8.8.8:443"), Resolver: netip.MustParseAddr("8.8.8.8")}
	if d.Opportunistic() {
		t.Error("a public resolver address must be verified")
	}
}

func record(addr netip.AddrPort) string { return recordPrio(1, addr) }

func recordPrio(prio int, addr netip.AddrPort) string {
	return `_dns.resolver.arpa. 60 IN SVCB ` + strconv.Itoa(prio) + ` example.com. alpn=h2 port=` +
		strconv.Itoa(int(addr.Port())) + ` ipv4hint=` + addr.Addr().String() + ` dohpath=/dns-query{?dns}`
}

func TestUnverifiedDesignationIsRefused(t *testing.T) {
	srv, addr, hits := dohServer(t)
	// 192.0.2.1 is not private, so only the certificate can vouch for it. It
	// does not name 192.0.2.1, the designation must be refused.
	plain := designating(t, record(addr))
	tr := newTransport("192.0.2.1", plain, roots(srv))
	defer tr.Close()
	if got := ask(t, tr); got != viaPlain {
		t.Fatalf("answer via %s, want plain: certificate does not name the resolver", got)
	}
	if hits.Load() != 0 {
		t.Error("a query reached the unverified designated resolver")
	}
}

func TestCertificateNamingResolverIsAccepted(t *testing.T) {
	srv, addr, _ := dohServer(t)
	plain := designating(t, record(addr))
	// The test certificate names 127.0.0.1. Loopback also qualifies as
	// opportunistic, so check the certificate path on its own too.
	d := Designation{Proto: protoDoH, Target: "example.com", Addr: addr, Resolver: netip.MustParseAddr("127.0.0.1")}
	if err := verifyResolverCert([]*x509.Certificate{srv.Certificate()}, d, roots(srv)); err != nil {
		t.Fatalf("certificate naming the resolver rejected: %v", err)
	}
	d.Resolver = netip.MustParseAddr("192.0.2.1")
	if err := verifyResolverCert([]*x509.Certificate{srv.Certificate()}, d, roots(srv)); err == nil {
		t.Fatal("certificate accepted for a resolver it does not name")
	}
	if err := verifyResolverCert([]*x509.Certificate{srv.Certificate()}, d, x509.NewCertPool()); err == nil {
		t.Fatal("untrusted certificate accepted")
	}

	tr := newTransport("127.0.0.1", plain, roots(srv))
	defer tr.Close()
	if got := ask(t, tr); got != viaDoH {
		t.Fatalf("answer via %s, want the designated resolver", got)
	}
}

func TestOpportunisticOnSameAddress(t *testing.T) {
	_, addr, hits := dohServer(t)
	plain := designating(t, record(addr))
	// Nothing trusts the certificate, the shared private address is enough.
	tr := newTransport("127.0.0.1", plain, x509.NewCertPool())
	defer tr.Close()
	if got := ask(t, tr); got != viaDoH {
		t.Fatalf("answer via %s, want the designated resolver", got)
	}
	before := plain.count()
	for range 3 {
		ask(t, tr)
	}
	if plain.count() != before {
		t.Error("plain resolver queried again while the designation is fresh")
	}
	if hits.Load() < 4 {
		t.Errorf("designated resolver saw %d queries, want every one", hits.Load())
	}
}

func TestNoRecordsStaysOnPlain(t *testing.T) {
	plain := designating(t)
	tr := newTransport("10.0.0.1", plain, nil)
	defer tr.Close()
	if got := ask(t, tr); got != viaPlain {
		t.Fatalf("answer via %s, want plain", got)
	}
}

func TestResolverNotAnsweringStaysOnPlain(t *testing.T) {
	down := &fakePlain{answer: func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("timeout") }}
	fallback := designating(t)
	tr := New([]Resolver{{Addr: netip.MustParseAddr("10.0.0.1"), Plain: down}}, fallback, nil)
	defer tr.Close()
	if got := ask(t, tr); got != viaPlain {
		t.Fatalf("answer via %s, want plain", got)
	}
}

func TestFailingDesignationIsDropped(t *testing.T) {
	srv, addr, _ := dohServer(t)
	plain := designating(t, record(addr))
	tr := newTransport("127.0.0.1", plain, roots(srv))
	defer tr.Close()
	if got := ask(t, tr); got != viaDoH {
		t.Fatalf("answer via %s, want the designated resolver", got)
	}

	srv.CloseClientConnections()
	srv.Listener.Close()
	q := new(dns.Msg)
	q.SetQuestion("host.example.", dns.TypeA)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		resp, err := tr.Exchange(ctx, q)
		cancel()
		if err == nil && resp.Answer[0].(*dns.A).A.String() == viaPlain {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("still on the dead designated resolver")
}

func TestDialGoesThroughDialFunc(t *testing.T) {
	_, addr, _ := dohServer(t)
	plain := designating(t, record(addr))
	var dialed atomic.Int32
	tr := newTransport("127.0.0.1", plain, x509.NewCertPool())
	tr.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		dialed.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, a)
	}
	defer tr.Close()
	ask(t, tr)
	if dialed.Load() == 0 {
		t.Error("designated resolver not reached through Dial")
	}
}

func TestExpectedNameIsAuthenticated(t *testing.T) {
	srv, addr, _ := dohServer(t)
	plain := designating(t, record(addr))

	// The certificate is valid for example.com and its CA is trusted.
	tr := newTransport("192.0.2.1", plain, roots(srv))
	tr.ServerName = "Example.com."
	defer tr.Close()
	if got := ask(t, tr); got != viaDoH {
		t.Fatalf("answer via %s, want the expected server", got)
	}
}

func exchangeErr(tr *Transport) error {
	q := new(dns.Msg)
	q.SetQuestion("host.example.", dns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := tr.Exchange(ctx, q)
	return err
}

func TestExpectedNameNeverFallsBackToPlain(t *testing.T) {
	srv, addr, hits := dohServer(t)

	// Same private address, which would do without a name. The untrusted
	// certificate must still be refused, and nothing may go out in plain.
	untrusted := newTransport("127.0.0.1", designating(t, record(addr)), x509.NewCertPool())
	untrusted.ServerName = "example.com"
	defer untrusted.Close()
	if err := exchangeErr(untrusted); err == nil {
		t.Error("untrusted certificate accepted for the expected name")
	}

	// A designation for another name is not the expected server.
	other := newTransport("127.0.0.1", designating(t, record(addr)), roots(srv))
	other.ServerName = "dns.other.example"
	defer other.Close()
	if err := exchangeErr(other); err == nil {
		t.Error("query answered although the expected server was not designated")
	}

	// No designation at all.
	none := newTransport("127.0.0.1", designating(t), roots(srv))
	none.ServerName = "example.com"
	defer none.Close()
	if err := exchangeErr(none); err == nil {
		t.Error("query answered in plain although a server name is expected")
	}
	if hits.Load() != 0 {
		t.Errorf("designated resolver answered %d queries, want none", hits.Load())
	}
}

func TestDeadSecondResolverDoesNotDelay(t *testing.T) {
	_, addr, _ := dohServer(t)
	working := designating(t, record(addr))
	dead := &fakePlain{answer: func(*dns.Msg) (*dns.Msg, error) {
		time.Sleep(queryTimeout)
		return nil, errors.New("timeout")
	}}
	tr := New([]Resolver{
		{Addr: netip.MustParseAddr("127.0.0.1"), Plain: working},
		{Addr: netip.MustParseAddr("10.0.0.2"), Plain: dead},
	}, working, nil)
	tr.RootCAs = x509.NewCertPool()
	defer tr.Close()

	start := time.Now()
	if got := ask(t, tr); got != viaDoH {
		t.Fatalf("answer via %s, want the designated resolver", got)
	}
	if time.Since(start) > queryTimeout/2 {
		t.Errorf("waited on the dead resolver: %s", time.Since(start))
	}
}

// A lost first query must not cost the whole timeout.
func TestLostQueryIsResent(t *testing.T) {
	var sent atomic.Int32
	lossy := &fakePlain{}
	answers := designating(t)
	lossy.answer = func(q *dns.Msg) (*dns.Msg, error) {
		if sent.Add(1) == 1 {
			time.Sleep(queryTimeout) // swallowed, like a packet before the handshake
			return nil, errors.New("timeout")
		}
		return answers.answer(q)
	}
	start := time.Now()
	_, _, err := discover(context.Background(), lossy, netip.MustParseAddr("10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("discovery took %s after a lost query", d)
	}
}

func TestSlowFirstResolverDoesNotDelayAnother(t *testing.T) {
	_, addr, _ := dohServer(t)
	working := designating(t, record(addr))
	slow := &fakePlain{answer: func(*dns.Msg) (*dns.Msg, error) {
		time.Sleep(queryTimeout)
		return nil, errors.New("timeout")
	}}
	tr := New([]Resolver{
		{Addr: netip.MustParseAddr("10.0.0.2"), Plain: slow},
		{Addr: netip.MustParseAddr("127.0.0.1"), Plain: working},
	}, working, nil)
	tr.RootCAs = x509.NewCertPool()
	defer tr.Close()

	start := time.Now()
	if got := ask(t, tr); got != viaDoH {
		t.Fatalf("answer via %s, want the designated resolver", got)
	}
	if d := time.Since(start); d > queryTimeout/2 {
		t.Errorf("waited %s on the slow resolver", d)
	}
}

// waitFor asks until the answer comes from want, or fails after a while.
func waitFor(t *testing.T, tr *Transport, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	got := ""
	for time.Now().Before(deadline) {
		if got = ask(t, tr); got == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("answers still via %s, want %s", got, want)
}

const (
	viaA = "192.0.2.1"
	viaB = "192.0.2.2"
)

// The publisher's priority decides between the servers one resolver offers,
// even when both are on the resolver's own address.
func TestSVCBPriorityIsHonoured(t *testing.T) {
	_, a, _ := markedServer(t, viaA, nil)
	_, b, _ := markedServer(t, viaB, nil)
	plain := designating(t, recordPrio(2, a), recordPrio(1, b))
	tr := newTransport("127.0.0.1", plain, x509.NewCertPool())
	defer tr.Close()
	waitFor(t, tr, viaB)
}

// A resolver earlier in the DNS line wins over a later one that answered
// first, once its servers have been checked.
func TestDNSLineOrderWinsAfterFastStart(t *testing.T) {
	_, a, _ := markedServer(t, viaA, nil)
	_, b, _ := markedServer(t, viaB, nil)
	slowFirst := designating(t, record(a))
	inner := slowFirst.answer
	slowFirst.answer = func(q *dns.Msg) (*dns.Msg, error) {
		time.Sleep(200 * time.Millisecond)
		return inner(q)
	}
	fastSecond := designating(t, record(b))
	tr := New([]Resolver{
		{Addr: netip.MustParseAddr("127.0.0.1"), Plain: slowFirst},
		{Addr: netip.MustParseAddr("127.0.0.1"), Plain: fastSecond},
	}, fastSecond, nil)
	tr.RootCAs = x509.NewCertPool()
	defer tr.Close()

	if got := ask(t, tr); got != viaB {
		t.Fatalf("first answer via %s, want the server found first", got)
	}
	waitFor(t, tr, viaA)
}

// When the server in use fails, the next one in the list answers the same
// query, without a new discovery. A later discovery moves back up once the
// preferred server works again.
func TestFailoverAndMoveBack(t *testing.T) {
	var aDown atomic.Bool
	_, a, _ := markedServer(t, viaA, &aDown)
	_, b, _ := markedServer(t, viaB, nil)
	plain := designating(t, recordPrio(1, a), recordPrio(2, b))
	tr := newTransport("127.0.0.1", plain, x509.NewCertPool())
	now := time.Now()
	var mu sync.Mutex
	tr.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	defer tr.Close()
	waitFor(t, tr, viaA)
	settled(t, tr)

	aDown.Store(true)
	before := plain.count()
	if got := ask(t, tr); got != viaB {
		t.Fatalf("answer via %s after the preferred server failed, want the next one", got)
	}
	if plain.count() != before {
		t.Error("failover ran a new discovery")
	}

	aDown.Store(false)
	mu.Lock()
	now = now.Add(maxTTL)
	mu.Unlock()
	waitFor(t, tr, viaA)
}

// An unchanged offer still on its preferred server is not probed again.
func TestRefreshWithoutChangeDoesNotProbe(t *testing.T) {
	_, a, hits := markedServer(t, viaA, nil)
	plain := designating(t, record(a))
	tr := newTransport("127.0.0.1", plain, x509.NewCertPool())
	now := time.Now()
	var mu sync.Mutex
	tr.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	defer tr.Close()
	waitFor(t, tr, viaA)
	settled(t, tr)

	queriesBefore := plain.count()
	mu.Lock()
	now = now.Add(maxTTL)
	mu.Unlock()
	hitsBefore := hits.Load()
	ask(t, tr)
	deadline := time.Now().Add(5 * time.Second)
	for plain.count() == queriesBefore && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if plain.count() == queriesBefore {
		t.Fatal("expired selection was not refreshed")
	}
	// The refresh may only add the query asked above.
	if got := hits.Load() - hitsBefore; got != 1 {
		t.Errorf("designated server saw %d queries during the refresh, want only the one asked", got)
	}
}

// settled waits until no discovery is running, so the full list is in use.
func settled(t *testing.T, tr *Transport) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		tr.mu.Lock()
		running := tr.running
		tr.mu.Unlock()
		if !running {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("discovery did not finish")
}

// With an expected name, a server designated by several resolvers is checked
// once.
func TestExpectedNameChecksEachServerOnce(t *testing.T) {
	srv, addr, hits := dohServer(t)
	plainA := designating(t, record(addr))
	plainB := designating(t, record(addr))
	tr := New([]Resolver{
		{Addr: netip.MustParseAddr("192.0.2.1"), Plain: plainA},
		{Addr: netip.MustParseAddr("192.0.2.2"), Plain: plainB},
	}, plainA, nil)
	tr.RootCAs = roots(srv)
	tr.ServerName = "example.com"
	defer tr.Close()
	waitFor(t, tr, viaDoH)
	settled(t, tr)

	tr.mu.Lock()
	n := len(tr.cur.ups)
	tr.mu.Unlock()
	if n != 1 {
		t.Errorf("list holds %d entries for one server, want 1", n)
	}
	if got := hits.Load(); got > 2 {
		t.Errorf("server probed %d times, want one probe and the query", got-1)
	}
	if up := tr.Upstream(); up.Discovery != "expected_name" {
		t.Errorf("discovery = %q", up.Discovery)
	}
}

func TestExpectedNameUnavailableStatus(t *testing.T) {
	tr := newTransport("127.0.0.1", designating(t), nil)
	tr.ServerName = "dns.example.com"
	defer tr.Close()
	_ = exchangeErr(tr)
	up := tr.Upstream()
	if up.Discovery != "expected_name_unavailable" || up.Server != "dns.example.com" || up.Protocol != "" {
		t.Errorf("status = %+v", up)
	}
}

func hasHint(hints []status.Hint, code, value string) bool {
	return slices.Contains(hints, status.Hint{Code: code, Value: value})
}

// A server used without an expected name, whose certificate is valid for its
// designated name, is reported as one that could be verified.
func TestExpectedNameAvailableHint(t *testing.T) {
	srv, addr, _ := dohServer(t)
	tr := newTransport("127.0.0.1", designating(t, record(addr)), roots(srv))
	defer tr.Close()
	waitFor(t, tr, viaDoH)
	settled(t, tr)
	if h := tr.Hints(); !hasHint(h, status.HintExpectedNameAvailable, "example.com") {
		t.Errorf("hints = %v", h)
	}

	// Not when the certificate is not trusted.
	untrusted := newTransport("127.0.0.1", designating(t, record(addr)), x509.NewCertPool())
	defer untrusted.Close()
	waitFor(t, untrusted, viaDoH)
	settled(t, untrusted)
	if h := untrusted.Hints(); len(h) != 0 {
		t.Errorf("hints for an untrusted certificate: %v", h)
	}

	// Not when the name is already expected.
	pinned := newTransport("127.0.0.1", designating(t, record(addr)), roots(srv))
	pinned.ServerName = "example.com"
	defer pinned.Close()
	waitFor(t, pinned, viaDoH)
	settled(t, pinned)
	if h := pinned.Hints(); len(h) != 0 {
		t.Errorf("hints with the name already expected: %v", h)
	}
}

func TestUnreachableResolverHint(t *testing.T) {
	_, addr, _ := dohServer(t)
	working := designating(t, record(addr))
	dead := &fakePlain{answer: func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("timeout") }}
	tr := New([]Resolver{
		{Addr: netip.MustParseAddr("127.0.0.1"), Plain: working},
		{Addr: netip.MustParseAddr("10.0.0.9"), Plain: dead},
	}, working, nil)
	tr.RootCAs = x509.NewCertPool()
	defer tr.Close()
	waitFor(t, tr, viaDoH)
	settled(t, tr)
	if h := tr.Hints(); !hasHint(h, status.HintResolverUnreachable, "10.0.0.9") {
		t.Errorf("hints = %v", h)
	}
}

func TestSurvey(t *testing.T) {
	_, addr, _ := dohServer(t)
	dead := &fakePlain{answer: func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("timeout") }}
	got, unreachable := Survey(context.Background(), []Resolver{
		{Addr: netip.MustParseAddr("10.0.0.9"), Plain: dead},
		{Addr: netip.MustParseAddr("127.0.0.1"), Plain: designating(t)},
		{Addr: netip.MustParseAddr("127.0.0.2"), Plain: designating(t, record(addr))},
	})
	if got != "example.com" {
		t.Errorf("designated = %q", got)
	}
	if len(unreachable) != 1 || unreachable[0].String() != "10.0.0.9" {
		t.Errorf("unreachable = %v", unreachable)
	}
}
