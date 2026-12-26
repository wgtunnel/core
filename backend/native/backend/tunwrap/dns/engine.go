package dns

import (
	"context"
	"fmt"
	"sync"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/status"
	"github.com/wgtunnel/backend/dns/transport"
)

// Engine is the DNS Engine used by the TUN
type Engine struct {
	mu         sync.RWMutex
	transports map[string]transport.Transport
	router     Router
	status     func() status.Status
	listen     func(func())
}

func NewEngine() *Engine {
	return &Engine{
		transports: make(map[string]transport.Transport),
	}
}

func (e *Engine) RegisterTransport(tag string, t transport.Transport) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.transports[tag] = t
}

func (e *Engine) GetTransport(tag string) (transport.Transport, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	t, ok := e.transports[tag]
	return t, ok
}

func (e *Engine) SetRouter(r Router) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.router = r
}

// SetStatusSource sets what Status reports, and listen, when not nil, how
// to be told it changed.
func (e *Engine) SetStatusSource(fn func() status.Status, listen func(func())) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.status = fn
	e.listen = listen
}

// SetStatusListener sets what is called when Status changes.
func (e *Engine) SetStatusListener(fn func()) {
	e.mu.RLock()
	listen := e.listen
	e.mu.RUnlock()
	if listen != nil {
		listen(fn)
	}
}

// Status describes the tunnel DNS upstream, false when nothing is known.
func (e *Engine) Status() (status.Status, bool) {
	e.mu.RLock()
	fn := e.status
	e.mu.RUnlock()
	if fn == nil {
		return status.Status{}, false
	}
	return fn(), true
}

func (e *Engine) SetLocalNetworkHandle(handle int64) {
	t, ok := e.GetTransport("local")
	if !ok {
		return
	}
	if lt, ok := t.(interface{ SetNetworkHandle(int64) }); ok {
		lt.SetNetworkHandle(handle)
	}
}

// Exchange is the main entry point (called when hijacking DNS from TUN)
func (e *Engine) Exchange(ctx context.Context, msg *dns.Msg) (*ExchangeResult, error) {
	e.mu.RLock()
	r := e.router
	e.mu.RUnlock()

	if r == nil {
		return nil, fmt.Errorf("dns: no router configured")
	}
	return r.Exchange(ctx, msg)
}

func (e *Engine) Close() error {
	e.mu.Lock()
	transports := e.transports
	router := e.router
	e.transports = nil
	e.router = nil
	e.status = nil
	e.mu.Unlock()

	var firstErr error
	for _, t := range transports {
		if err := t.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if router != nil {
		if err := router.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
