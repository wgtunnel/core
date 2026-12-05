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

// LocalTransport is an extended interface for transports that talk to
// the platform's underlying network resolver
type LocalTransport interface {
	Transport
	SetNetworkHandleFunc(fn func() int64)
}

// RTT is a smoothed round trip time of answered queries, so stall detection
// scales with the link instead of cutting off slow but healthy connections.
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
