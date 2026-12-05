package resolve

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fakeResolver struct {
	mu      sync.Mutex
	queries []uint16
	answers map[uint16][]dns.RR
	err     error
}

func (f *fakeResolver) Exchange(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	qt := msg.Question[0].Qtype
	f.queries = append(f.queries, qt)
	if f.err != nil {
		return nil, f.err
	}
	resp := new(dns.Msg)
	resp.SetReply(msg)
	resp.Answer = f.answers[qt]
	return resp, nil
}

func (f *fakeResolver) Close() error { return nil }

func (f *fakeResolver) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queries)
}

func a(t *testing.T, name, ip string, ttl uint32) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(dns.Fqdn(name) + " " + strconv.FormatUint(uint64(ttl), 10) + " IN A " + ip)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

type dialRecorder struct {
	mu    sync.Mutex
	addrs []string
	fail  map[string]bool
}

func (d *dialRecorder) dial(_ context.Context, _, addr string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.addrs = append(d.addrs, addr)
	if d.fail[addr] {
		return nil, errors.New("refused")
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func TestDialResolvesHostnameAndKeepsPort(t *testing.T) {
	r := &fakeResolver{answers: map[uint16][]dns.RR{
		dns.TypeA: {a(t, "dns.home.example.com", "10.0.0.53", 300)},
	}}
	rec := &dialRecorder{}
	d := NewDialer(r, rec.dial, false)

	c, err := d.DialContext(context.Background(), "tcp", "dns.home.example.com:853")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if len(rec.addrs) != 1 || rec.addrs[0] != "10.0.0.53:853" {
		t.Fatalf("dialed %v", rec.addrs)
	}
}

func TestDialLiteralIPSkipsLookup(t *testing.T) {
	r := &fakeResolver{}
	rec := &dialRecorder{}
	d := NewDialer(r, rec.dial, true)

	c, err := d.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if r.count() != 0 {
		t.Fatalf("expected no lookups, got %d", r.count())
	}
}

func TestCacheHonoursTTLWithFloor(t *testing.T) {
	r := &fakeResolver{answers: map[uint16][]dns.RR{
		dns.TypeA: {a(t, "dns.home.example.com", "10.0.0.53", 1)},
	}}
	rec := &dialRecorder{}
	d := NewDialer(r, rec.dial, false)
	now := time.Unix(1000, 0)
	d.now = func() time.Time { return now }

	for range 2 {
		c, err := d.DialContext(context.Background(), "tcp", "dns.home.example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	if r.count() != 1 {
		t.Fatalf("expected cached lookup, got %d queries", r.count())
	}

	now = now.Add(minTTL + time.Second)
	c, err := d.DialContext(context.Background(), "tcp", "dns.home.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if r.count() != 2 {
		t.Fatalf("expected refresh after TTL, got %d queries", r.count())
	}
}

func TestFallsBackAcrossAddressesAndForgetsOnFailure(t *testing.T) {
	r := &fakeResolver{answers: map[uint16][]dns.RR{
		dns.TypeA: {
			a(t, "dns.home.example.com", "10.0.0.1", 300),
			a(t, "dns.home.example.com", "10.0.0.2", 300),
		},
	}}
	rec := &dialRecorder{fail: map[string]bool{"10.0.0.1:443": true}}
	d := NewDialer(r, rec.dial, false)

	c, err := d.DialContext(context.Background(), "tcp", "dns.home.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()

	rec.fail["10.0.0.2:443"] = true
	if _, err := d.DialContext(context.Background(), "tcp", "dns.home.example.com:443"); err == nil {
		t.Fatal("expected dial failure")
	}
	before := r.count()
	_, _ = d.DialContext(context.Background(), "tcp", "dns.home.example.com:443")
	if r.count() == before {
		t.Fatal("expected a fresh lookup after all addresses failed")
	}
}

func TestLookupErrorPropagates(t *testing.T) {
	r := &fakeResolver{err: errors.New("unreachable")}
	d := NewDialer(r, (&dialRecorder{}).dial, true)
	if _, err := d.DialContext(context.Background(), "tcp", "dns.home.example.com:443"); err == nil {
		t.Fatal("expected error")
	}
}

func TestNoAddressesIsError(t *testing.T) {
	r := &fakeResolver{answers: map[uint16][]dns.RR{}}
	d := NewDialer(r, (&dialRecorder{}).dial, true)
	if _, err := d.DialContext(context.Background(), "tcp", "dns.home.example.com:443"); err == nil {
		t.Fatal("expected error")
	}
}
