package status

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/transport"
)

type fake struct {
	err error
	up  *Upstream
}

func (f *fake) Exchange(context.Context, *dns.Msg) (*dns.Msg, error) { return new(dns.Msg), f.err }
func (f *fake) Close() error                                         { return nil }

type describing struct{ fake }

func (d *describing) Upstream() Upstream { return *d.up }

func TestHealthFollowsConsecutiveFailures(t *testing.T) {
	f := &fake{}
	tr := Track("doh", f, Upstream{Protocol: "doh", Server: "dns.example", Security: Authenticated})
	ctx := context.Background()

	f.err = errors.New("timeout")
	for range unhealthyAfter - 1 {
		_, _ = tr.Exchange(ctx, new(dns.Msg))
	}
	if s := tr.Status(); !s.Healthy || s.LastError != "" {
		t.Fatalf("unhealthy after %d failures: %+v", unhealthyAfter-1, s)
	}
	_, _ = tr.Exchange(ctx, new(dns.Msg))
	s := tr.Status()
	if s.Healthy || s.LastError != "timeout" || s.Failures != unhealthyAfter || s.Queries != unhealthyAfter {
		t.Fatalf("status after %d failures: %+v", unhealthyAfter, s)
	}

	f.err = nil
	_, _ = tr.Exchange(ctx, new(dns.Msg))
	if s := tr.Status(); !s.Healthy || s.LastError != "" {
		t.Fatalf("still unhealthy after a good answer: %+v", s)
	}

	f.err = context.Canceled
	before := tr.Status().Queries
	_, _ = tr.Exchange(ctx, new(dns.Msg))
	if tr.Status().Queries != before {
		t.Error("a cancelled query was counted")
	}
}

func TestDescriberAndDialedAddress(t *testing.T) {
	up := &Upstream{Protocol: "doh", Server: "dns.example", Security: Opportunistic, Discovery: "opportunistic"}
	tr := Track("ddr", &describing{fake{up: up}}, Upstream{})
	if s := tr.Status(); s.Mode != "ddr" || s.Protocol != "doh" || s.Discovery != "opportunistic" {
		t.Fatalf("describer not used: %+v", s)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dial := tr.RecordDial((&net.Dialer{}).DialContext)
	c, err := dial(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if got := tr.Status().Address; got != ln.Addr().String() {
		t.Errorf("address = %q, want the dialed %s", got, ln.Addr())
	}

	up.Address = "10.0.0.1:443"
	if got := tr.Status().Address; got != "10.0.0.1:443" {
		t.Errorf("address = %q, the transport's own must win", got)
	}
}

type source struct{ ok bool }

func (s source) DNSStatus() (Status, bool)   { return Status{Mode: "plain", Healthy: true}, s.ok }
func (s source) SetDNSStatusListener(func()) {}

func TestChangedOnlyOnHealthFlip(t *testing.T) {
	f := &fake{}
	tr := Track("doh", f, Upstream{})
	calls := 0
	tr.SetListener(func() { calls++ })
	ctx := context.Background()
	for range 5 {
		_, _ = tr.Exchange(ctx, new(dns.Msg))
	}
	f.err = errors.New("timeout")
	for range unhealthyAfter + 2 {
		_, _ = tr.Exchange(ctx, new(dns.Msg))
	}
	if calls != 1 {
		t.Fatalf("listener called %d times going unhealthy, want 1", calls)
	}
	f.err = nil
	_, _ = tr.Exchange(ctx, new(dns.Msg))
	_, _ = tr.Exchange(ctx, new(dns.Msg))
	if calls != 2 {
		t.Fatalf("listener called %d times in all, want 2", calls)
	}
}

type listening struct {
	source
	fn func()
}

func (l *listening) SetDNSStatusListener(fn func()) { l.fn = fn }

func TestRegisterSendsChanges(t *testing.T) {
	got := make(chan string, 1)
	SetNotifier(func(h int32, s string) {
		if h == 11 {
			got <- s
		}
	})
	defer SetNotifier(nil)
	l := &listening{source: source{ok: true}}
	Register(11, l)
	l.fn()
	select {
	case s := <-got:
		if !strings.Contains(s, `"mode":"plain"`) {
			t.Errorf("sent %s", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("change not sent")
	}
	Unregister(11)
	if l.fn != nil {
		t.Error("listener kept after Unregister")
	}
}

func TestRegistry(t *testing.T) {
	Register(7, source{ok: true})
	Register(8, "not a source")
	Register(9, source{ok: false})
	defer Unregister(9)

	if got := JSON(7); !strings.Contains(got, `"mode":"plain"`) || !strings.Contains(got, `"healthy":true`) {
		t.Errorf("JSON(7) = %s", got)
	}
	if JSON(8) != "" || JSON(9) != "" {
		t.Error("status reported for a tunnel without one")
	}
	Unregister(7)
	if JSON(7) != "" {
		t.Error("status still reported after Unregister")
	}
}

func TestHintsAreReportedAndNotified(t *testing.T) {
	tr := Track("plain", &fake{}, Upstream{})
	calls := 0
	tr.SetListener(func() { calls++ })
	h := []Hint{{Code: HintResolverUnreachable, Value: "10.0.0.9"}}
	tr.SetHints(h)
	tr.SetHints(h)
	tr.SetHints(nil)
	if calls != 2 {
		t.Errorf("listener called %d times, want 2 (set, then cleared)", calls)
	}
	tr.SetHints(h)
	if got := tr.Status().Hints; len(got) != 1 || got[0] != h[0] {
		t.Errorf("hints = %v", got)
	}

	answered := make(chan struct{})
	tr.OnAnswer = func() { close(answered) }
	_, _ = tr.Exchange(context.Background(), new(dns.Msg))
	_, _ = tr.Exchange(context.Background(), new(dns.Msg))
	select {
	case <-answered:
	case <-time.After(2 * time.Second):
		t.Fatal("OnAnswer not run")
	}
}

type slowLink struct{ fake }

func (slowLink) QueryTimeout() time.Duration { return 42 * time.Second }

func TestQueryTimeoutPassesThrough(t *testing.T) {
	if got := transport.QueryTimeout(Track("doh", &slowLink{}, Upstream{})); got != 42*time.Second {
		t.Errorf("tracked timeout = %v", got)
	}
	if got := transport.QueryTimeout(Track("plain", &fake{}, Upstream{})); got != transport.DefaultQueryTimeout {
		t.Errorf("default timeout = %v", got)
	}
}
