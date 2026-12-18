// Package status describes what the tunnel DNS is doing right now, for the
// app to show: which server answers, how it is protected, and whether
// queries get through.
package status

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/transport"
)

// Security levels of the upstream in use.
const (
	// Authenticated: encrypted, and the server proved who it is.
	Authenticated = "authenticated"
	// Opportunistic: encrypted, but the server's identity is not checked.
	Opportunistic = "opportunistic"
	Unencrypted   = "unencrypted"
)

// unhealthyAfter is how many queries in a row must fail before the status
// stops saying DNS works. One lost query is not worth a warning.
const unhealthyAfter = 3

// Upstream is the server queries go to.
type Upstream struct {
	// Protocol in use: doh, dot, plain or system. Empty while none is chosen.
	Protocol string `json:"protocol,omitempty"`
	// Server is the name the server is known by, when it has one.
	Server string `json:"server,omitempty"`
	// Address is the server's IP address and port.
	Address  string `json:"address,omitempty"`
	Security string `json:"security,omitempty"`
	// Discovery says how an automatically discovered server was accepted,
	// or why there is none: verified, expected_name, opportunistic, none,
	// expected_name_unavailable, unreachable or pending.
	Discovery string `json:"discovery,omitempty"`
}

// Hint codes: things the user could change for better DNS, reported as is.
const (
	// HintExpectedNameAvailable: the encrypted server in use has a valid
	// certificate for Value, which as the expected server name would verify it.
	HintExpectedNameAvailable = "expected_name_available"
	// HintDDRAvailable: the tunnel's DNS servers designate the encrypted
	// server Value, which is not the one in use.
	HintDDRAvailable = "ddr_available"
	// HintResolverUnreachable: the tunnel DNS server Value does not answer.
	HintResolverUnreachable = "resolver_unreachable"
)

// Hint is one thing the user could change, see the Hint codes.
type Hint struct {
	Code  string `json:"code"`
	Value string `json:"value,omitempty"`
}

// HintSource is implemented by transports that have hints of their own.
type HintSource interface {
	Hints() []Hint
}

// Status is Upstream plus how queries through it are doing.
type Status struct {
	// Mode is the configured transport, which for ddr differs from Protocol.
	Mode string `json:"mode"`
	Upstream
	Healthy   bool   `json:"healthy"`
	Queries   uint64 `json:"queries"`
	Failures  uint64 `json:"failures"`
	LastError string `json:"lastError,omitempty"`
	Hints     []Hint `json:"hints,omitempty"`
}

// Describer is implemented by transports that pick their upstream while
// running. The others are described by whoever configured them.
type Describer interface {
	Upstream() Upstream
}

// Tracked wraps a transport and keeps its Status.
type Tracked struct {
	transport.Transport
	mode   string
	static Upstream

	queries  atomic.Uint64
	failures atomic.Uint64
	streak   atomic.Uint32
	lastErr  atomic.Pointer[string]
	dialed   atomic.Pointer[string]
	listener atomic.Pointer[func()]
	hints    atomic.Pointer[[]Hint]
	answered sync.Once
	// OnAnswer, when set before use, runs once after the first answer, when
	// the tunnel is known to carry DNS.
	OnAnswer func()
}

// SetHints replaces the hints kept here, next to those of the transport.
func (t *Tracked) SetHints(h []Hint) {
	prev := t.hints.Swap(&h)
	if prev == nil && len(h) == 0 {
		return
	}
	if prev != nil && slices.Equal(*prev, h) {
		return
	}
	t.Changed()
}

// SetListener sets what Changed calls.
func (t *Tracked) SetListener(fn func()) {
	if fn == nil {
		t.listener.Store(nil)
		return
	}
	t.listener.Store(&fn)
}

// Changed tells the listener the status is different: a new upstream, or
// queries started or stopped failing. Query counts alone do not count.
func (t *Tracked) Changed() {
	if fn := t.listener.Load(); fn != nil {
		(*fn)()
	}
}

// Track wraps t. up describes the upstream unless t is a Describer.
func Track(mode string, t transport.Transport, up Upstream) *Tracked {
	return &Tracked{Transport: t, mode: mode, static: up}
}

func (t *Tracked) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	resp, err := t.Transport.Exchange(ctx, msg)
	// A caller that gave up says nothing about the server.
	if errors.Is(err, context.Canceled) {
		return resp, err
	}
	t.queries.Add(1)
	if err != nil {
		t.failures.Add(1)
		s := err.Error()
		t.lastErr.Store(&s)
		if t.streak.Add(1) == unhealthyAfter {
			t.Changed()
		}
		return resp, err
	}
	if t.streak.Swap(0) >= unhealthyAfter {
		t.Changed()
	}
	if t.OnAnswer != nil {
		t.answered.Do(func() { go t.OnAnswer() })
	}
	return resp, nil
}

// RecordDial returns dial with the address of each connection it opens kept
// as the upstream address, for upstreams given by name.
func (t *Tracked) RecordDial(
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dial == nil {
		return nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err == nil && c.RemoteAddr() != nil {
			s := c.RemoteAddr().String()
			t.dialed.Store(&s)
		}
		return c, err
	}
}

func (t *Tracked) Status() Status {
	up := t.static
	if d, ok := t.Transport.(Describer); ok {
		up = d.Upstream()
	}
	if up.Address == "" {
		if a := t.dialed.Load(); a != nil {
			up.Address = *a
		}
	}
	s := Status{
		Mode:     t.mode,
		Upstream: up,
		Healthy:  t.streak.Load() < unhealthyAfter,
		Queries:  t.queries.Load(),
		Failures: t.failures.Load(),
	}
	if e := t.lastErr.Load(); e != nil && !s.Healthy {
		s.LastError = *e
	}
	if h := t.hints.Load(); h != nil {
		s.Hints = append(s.Hints, *h...)
	}
	if hs, ok := t.Transport.(HintSource); ok {
		s.Hints = append(s.Hints, hs.Hints()...)
	}
	return s
}

// Source reports the DNS status of one tunnel, and calls the listener when
// it changes.
type Source interface {
	DNSStatus() (Status, bool)
	SetDNSStatusListener(fn func())
}

var (
	mu      sync.Mutex
	sources = make(map[int32]Source)
	// notify delivers a changed status to the app, see SetNotifier.
	notify atomic.Pointer[func(handle int32, json string)]
)

// SetNotifier sets where changed statuses are sent.
func SetNotifier(fn func(handle int32, json string)) {
	if fn == nil {
		notify.Store(nil)
		return
	}
	notify.Store(&fn)
}

// Register makes the status of a running tunnel available by its handle,
// and sends it on every change. dev is the tunnel's device, anything that is
// not a Source is ignored.
func Register(handle int32, dev any) {
	src, ok := dev.(Source)
	if !ok {
		return
	}
	mu.Lock()
	sources[handle] = src
	mu.Unlock()
	src.SetDNSStatusListener(func() {
		// Off the DNS path, and out of whatever lock the change was made in.
		go func() {
			fn := notify.Load()
			if fn == nil {
				return
			}
			if s := JSON(handle); s != "" {
				(*fn)(handle, s)
			}
		}()
	})
}

func Unregister(handle int32) {
	mu.Lock()
	src := sources[handle]
	delete(sources, handle)
	mu.Unlock()
	if src != nil {
		src.SetDNSStatusListener(nil)
	}
}

// JSON returns the status of the tunnel, or "" when it has no DNS engine.
func JSON(handle int32) string {
	mu.Lock()
	src := sources[handle]
	mu.Unlock()
	if src == nil {
		return ""
	}
	s, ok := src.DNSStatus()
	if !ok {
		return ""
	}
	b, err := json.Marshal(s)
	if err != nil {
		return ""
	}
	return string(b)
}

// QueryTimeout passes on the wrapped transport's lookup time, which may
// follow the link's latency.
func (t *Tracked) QueryTimeout() time.Duration {
	return transport.QueryTimeout(t.Transport)
}
