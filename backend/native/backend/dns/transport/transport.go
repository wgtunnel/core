package transport

import (
	"context"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Transport is the common interface all DNS transports
type Transport interface {
	Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error)
	Close() error
}

// PerAttemptContext bounds one candidate attempt to a fair share of whatever time remains on ctx,
// splitting evenly across remainingAttempts. Without this, transports that loop over multiple
// upstream addresses using the same shared ctx let a single slow/unreachable
// candidate consume the entire deadline, starving every later fallback
// candidate of any chance to be tried at all.
func PerAttemptContext(ctx context.Context, remainingAttempts int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || remainingAttempts <= 1 {
		return context.WithCancel(ctx)
	}
	share := time.Until(deadline) / time.Duration(remainingAttempts)
	if share <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, share)
}

// DefaultQueryTimeout is how long one lookup may take on transports without their own estimate.
const DefaultQueryTimeout = 5 * time.Second

// MaxQueryTimeout caps a lookup on slow links. Android's resolver has usually retried by then,
// and the retry joins the same lookup.
const MaxQueryTimeout = 15 * time.Second

// QueryTimeouter is implemented by transports whose lookup time follows the link's latency.
type QueryTimeouter interface {
	QueryTimeout() time.Duration
}

// QueryTimeout is how long a lookup through t may take.
func QueryTimeout(t Transport) time.Duration {
	if qt, ok := t.(QueryTimeouter); ok {
		return qt.QueryTimeout()
	}
	return DefaultQueryTimeout
}

// LocalTransport is an extended interface for transports that talk to
// the platform's underlying network resolver
type LocalTransport interface {
	Transport
	SetNetworkHandleFunc(fn func() int64)
}

// RTT is a smoothed round trip time of answered queries and TCP connects, so timeouts
// scale with the link instead of cutting off slow but healthy connections.
type RTT struct {
	mu   sync.Mutex
	srtt time.Duration
}

// Observe records one answered query, weighted 1/8 like TCP's SRTT.
func (r *RTT) Observe(d time.Duration) {
	if d <= 0 {
		return
	}
	r.mu.Lock()
	if r.srtt == 0 {
		r.srtt = d
	} else {
		r.srtt += (d - r.srtt) / 8
	}
	r.mu.Unlock()
}

// StallTimeout is how long a reused connection may go without replying before
// it's treated as dead: 3x the smoothed RTT, never below floor.
func (r *RTT) StallTimeout(floor time.Duration) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return max(floor, 3*r.srtt)
}

// QueryTimeout is a whole lookup's budget, which on a fresh connection includes the TCP and
// TLS handshakes: 4x the smoothed RTT, between floor and MaxQueryTimeout.
func (r *RTT) QueryTimeout(floor time.Duration) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return min(max(floor, 4*r.srtt), max(floor, MaxQueryTimeout))
}
