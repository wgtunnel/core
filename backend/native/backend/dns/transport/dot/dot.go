package dot

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/transport"
	"github.com/wgtunnel/backend/log"
)

// maxIdleConnsPerServer caps how many idle TLS connections are kept warm per
// upstream server. Bounded so a burst of concurrent lookups doesn't accumulate connections indefinitely.
const maxIdleConnsPerServer = 8

// maxPooledIdle is how long a warm DoT connection may sit unused. Servers that
// advertise a shorter keepalive, or close sooner, are handled per connection.
const maxPooledIdle = 30 * time.Second

// keepaliveMargin retires a connection this long before the server's advertised
// keepalive runs out, so a query doesn't race the server's close.
const keepaliveMargin = 500 * time.Millisecond

// reusedReplyTimeout is the shortest wait on a reused connection that was silently
// dropped, so a fresh dial still fits in the attempt. Slow links wait longer, see RTT.
const reusedReplyTimeout = 2 * time.Second

// aliveProbe is how long isAlive waits for a pending EOF or reset.
const aliveProbe = time.Millisecond

// warmWindow is how long after the last answer idle connections are kept warm
const warmWindow = 30 * time.Second

// pingLead is how long before the server's idle close a keepalive
// query is sent.
const pingLead = 3 * time.Second

// minPingLifetime is the shortest idle close that is kept open with
// queries. Servers closing faster than this would need near constant traffic.
const minPingLifetime = 5 * time.Second

// warmInterval is how often idle connections are checked during warmWindow.
const warmInterval = time.Second

// warmDialGap is the minimum time between background dials to one server, so a
// server with a very short keepalive isn't redialed constantly.
const warmDialGap = 10 * time.Second

type idleConn struct {
	conn     *dns.Conn
	lastUsed time.Time
	expires  time.Time
}

type Transport struct {
	Servers     []string // should be pre-resolved
	ServerName  string   // TLS SNI
	Timeout     time.Duration
	Dialer      *net.Dialer
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	RootCAs     *x509.CertPool // nil = system roots
	// TLSConfig replaces the default TLS settings when set.
	TLSConfig *tls.Config

	initOnce sync.Once
	client   *dns.Client
	sessions tls.ClientSessionCache

	poolMu   sync.Mutex
	pools    map[string]chan *idleConn // server -> idle connections
	lastOK   map[string]time.Time      // server -> last answer, for warming
	lastWarm map[string]time.Time      // server -> last background dial
	lifetime map[string]time.Duration  // server -> shortest observed idle close
	inFlight map[string]int            // server -> lookups holding or dialing a connection
	rtt      transport.RTT
	warming  bool
	closed   bool
	closedCh chan struct{}
}

func New(servers []string, serverName string) *Transport {
	return &Transport{
		Servers:    servers,
		ServerName: serverName,
		Timeout:    6 * time.Second,
		pools:      make(map[string]chan *idleConn),
		lastOK:     make(map[string]time.Time),
		lastWarm:   make(map[string]time.Time),
		lifetime:   make(map[string]time.Duration),
		inFlight:   make(map[string]int),
		closedCh:   make(chan struct{}),
		sessions:   tls.NewLRUClientSessionCache(0),
	}
}

func (t *Transport) Type() string { return "dot" }

func (t *Transport) QueryTimeout() time.Duration {
	return t.rtt.QueryTimeout(transport.DefaultQueryTimeout)
}

// init lazily builds the fallback dns.Client used only when no DialContext is supplied
func (t *Transport) init() {
	t.initOnce.Do(func() {
		dialer := t.Dialer
		if dialer == nil {
			dialer = &net.Dialer{Timeout: t.Timeout}
		}
		t.client = &dns.Client{
			Net:       "tcp-tls",
			Dialer:    dialer,
			Timeout:   t.Timeout,
			TLSConfig: t.tlsConfig(),
		}
	})
}

func (t *Transport) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if len(t.Servers) == 0 {
		return nil, fmt.Errorf("dot: no servers configured")
	}

	var lastErr error
	for i, server := range t.Servers {
		attemptCtx, cancel := transport.PerAttemptContext(ctx, len(t.Servers)-i)
		var m *dns.Msg
		var err error
		if t.DialContext != nil {
			m, err = t.exchangePooled(attemptCtx, msg, server)
		} else {
			t.init()
			m, _, err = t.client.ExchangeContext(attemptCtx, msg, server)
		}
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if m == nil {
			lastErr = fmt.Errorf("dot: empty response from %s", server)
			continue
		}
		return m, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("dot: all servers failed")
	}
	return nil, lastErr
}

// exchangePooled reuses a warm TLS connection to server when one is idle in the
// pool, avoiding a fresh TCP+TLS handshake on every query.
func (t *Transport) exchangePooled(ctx context.Context, msg *dns.Msg, server string) (*dns.Msg, error) {
	t.poolMu.Lock()
	t.inFlight[server]++
	t.poolMu.Unlock()
	defer func() {
		t.poolMu.Lock()
		t.inFlight[server]--
		t.poolMu.Unlock()
	}()
	conn, reused, err := t.checkoutConn(ctx, server)
	if err != nil {
		return nil, err
	}

	limit := t.QueryTimeout()
	if reused {
		limit = t.rtt.StallTimeout(reusedReplyTimeout)
	}
	m, keepalive, err := t.exchangeOnConn(ctx, conn, msg, limit)
	if err != nil {
		_ = conn.Close()
		// A reused socket can fail because the server already closed it. The
		// other idle sockets from that burst usually died with it, so drop
		// them and dial once.
		if !reused || ctx.Err() != nil {
			return nil, err
		}
		log.Debug("DoT", "reused connection failed, retrying on a new one: %v", err)
		t.discardIdle(server)
		fresh, dialErr := t.dialConn(ctx, server)
		if dialErr != nil {
			return nil, dialErr
		}
		m, keepalive, err = t.exchangeOnConn(ctx, fresh, msg, t.QueryTimeout())
		if err != nil {
			_ = fresh.Close()
			return nil, err
		}
		return t.finishConn(ctx, server, fresh, m, keepalive)
	}
	return t.finishConn(ctx, server, conn, m, keepalive)
}

// finishConn returns msg to the caller. The socket is pooled only when ctx is
// still active. A read can succeed and the context can end immediately
// afterward. That answer is still valid.
func (t *Transport) finishConn(ctx context.Context, server string, conn *dns.Conn, msg *dns.Msg, keepalive time.Duration) (*dns.Msg, error) {
	t.markAnswered(server)
	if ctx.Err() != nil {
		_ = conn.Close()
		return msg, nil
	}
	t.releaseConn(server, conn, keepalive)
	return msg, nil
}

// exchangeOnConn honors ctx in addition to the transport's own Timeout, so a
// caller that times out or cancels early isn't left blocked on this connection's I/O
// for up to the full t.Timeout regardless of what the caller actually asked.
// It also returns the server's advertised idle timeout, or -1 if none was sent.
func (t *Transport) exchangeOnConn(ctx context.Context, conn *dns.Conn, msg *dns.Msg, limit time.Duration) (*dns.Msg, time.Duration, error) {
	deadline := time.Now().Add(limit)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, -1, err
	}

	query, addedOpt := withKeepalive(msg)

	// Stopped is closed only after the watcher has chosen a branch.
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
			// Unblocks WriteMsg/ReadMsg immediately instead of waiting out
			// the socket deadline as the caller has already given up.
			_ = conn.Close()
		case <-stop:
		}
	}()

	start := time.Now()
	writeErr := conn.WriteMsg(query)
	var resp *dns.Msg
	var readErr error
	if writeErr == nil {
		resp, readErr = conn.ReadMsg()
	}
	close(stop)
	<-stopped
	if writeErr != nil {
		return nil, -1, writeErr
	}
	if readErr != nil {
		return nil, -1, readErr
	}
	t.rtt.Observe(time.Since(start))
	return resp, takeKeepalive(resp, addedOpt), nil
}

// withKeepalive asks the server how long it will hold the connection open
// It works on a copy and reports whether it had to add EDNS.
func withKeepalive(msg *dns.Msg) (*dns.Msg, bool) {
	q := msg.Copy()
	opt := q.IsEdns0()
	added := opt == nil
	if added {
		q.SetEdns0(dns.DefaultMsgSize, false)
		opt = q.IsEdns0()
	}
	for _, o := range opt.Option {
		if o.Option() == dns.EDNS0TCPKEEPALIVE {
			return q, added
		}
	}
	opt.Option = append(opt.Option, &dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE})
	return q, added
}

// takeKeepalive removes the keepalive option from resp, since the caller asked
// over UDP where it is not allowed, and returns its timeout or -1. When EDNS was
// only added for the option, the whole OPT record is removed.
func takeKeepalive(resp *dns.Msg, addedOpt bool) time.Duration {
	timeout := time.Duration(-1)
	opt := resp.IsEdns0()
	if opt == nil {
		return timeout
	}
	kept := opt.Option[:0]
	for _, o := range opt.Option {
		if k, ok := o.(*dns.EDNS0_TCP_KEEPALIVE); ok {
			// Some servers (ControlD) echo the option without a value, which parses
			// as 0. Treat 0 as unknown, an actual early close is caught by isAlive.
			if k.Timeout > 0 {
				timeout = time.Duration(k.Timeout) * 100 * time.Millisecond
			}
			continue
		}
		kept = append(kept, o)
	}
	opt.Option = kept
	if addedOpt {
		extra := resp.Extra[:0]
		for _, rr := range resp.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, rr)
			}
		}
		resp.Extra = extra
	}
	return timeout
}

func (t *Transport) checkoutConn(ctx context.Context, server string) (conn *dns.Conn, reused bool, err error) {
	pool := t.poolFor(server)
	for {
		select {
		case c := <-pool:
			if c == nil || c.conn == nil {
				return nil, false, fmt.Errorf("dot: transport closed")
			}
			if !t.usable(server, c) {
				_ = c.conn.Close()
				continue
			}
			return c.conn, true, nil
		default:
			conn, err = t.dialConn(ctx, server)
			return conn, false, err
		}
	}
}

// usable reports whether an idle connection can be reused. One the server
// closed records how long that server keeps idle connections.
func (t *Transport) usable(server string, c *idleConn) bool {
	if !time.Now().Before(c.expires) {
		return false
	}
	if isAlive(c.conn) {
		return true
	}
	observed := time.Since(c.lastUsed)
	t.poolMu.Lock()
	if cur, ok := t.lifetime[server]; !ok || observed < cur {
		t.lifetime[server] = observed
	}
	t.poolMu.Unlock()
	return false
}

// ping sends a small query on an idle connection to reset the server's idle
// timer, and reports whether the connection is still good.
func (t *Transport) ping(c *idleConn) bool {
	m := new(dns.Msg)
	m.SetQuestion(".", dns.TypeSOA)
	limit := t.rtt.StallTimeout(reusedReplyTimeout)
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	_, keepalive, err := t.exchangeOnConn(ctx, c.conn, m, limit)
	if err != nil {
		return false
	}
	c.lastUsed = time.Now()
	c.expires = c.lastUsed.Add(idleFor(keepalive))
	return true
}

// idleFor is how long a connection may sit in the pool given the server's
// advertised keepalive, or -1 if none was sent.
func idleFor(keepalive time.Duration) time.Duration {
	if keepalive >= 0 && keepalive-keepaliveMargin < maxPooledIdle {
		return keepalive - keepaliveMargin
	}
	return maxPooledIdle
}

// isAlive reports whether an idle connection is still open. A server that closed
// it has left an EOF or reset to read. Reading through TLS also consumes any
// post-handshake messages such as session tickets.
func isAlive(conn *dns.Conn) bool {
	if err := conn.SetReadDeadline(time.Now().Add(aliveProbe)); err != nil {
		return false
	}
	var b [1]byte
	_, err := conn.Conn.Read(b[:])
	// Idle DoT has no unsolicited data, so anything other than a timeout means
	// the connection is closed or out of sync.
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (t *Transport) tlsConfig() *tls.Config {
	if t.TLSConfig != nil {
		c := t.TLSConfig.Clone()
		if c.ClientSessionCache == nil {
			c.ClientSessionCache = t.sessions
		}
		return c
	}
	return &tls.Config{
		ServerName:         t.ServerName,
		MinVersion:         tls.VersionTLS12,
		RootCAs:            t.RootCAs,
		ClientSessionCache: t.sessions,
	}
}

func (t *Transport) dialConn(ctx context.Context, server string) (*dns.Conn, error) {
	start := time.Now()
	raw, err := t.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	// A connect takes one round trip, so a slow link is measured even when the lookup then
	// runs out of time
	t.rtt.Observe(time.Since(start))
	tlsConn := tls.Client(raw, t.tlsConfig())
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &dns.Conn{Conn: tlsConn}, nil
}

func (t *Transport) poolFor(server string) chan *idleConn {
	t.poolMu.Lock()
	defer t.poolMu.Unlock()
	pool := t.pools[server]
	if pool == nil {
		pool = make(chan *idleConn, maxIdleConnsPerServer)
		t.pools[server] = pool
	}
	return pool
}

// releaseConn returns conn to the idle pool, or closes it if the transport has
// been closed, the pool for this server is already full, or the server asked
// for the connection to be closed. keepalive is the server's advertised idle
// timeout, or -1 if unknown.
func (t *Transport) releaseConn(server string, conn *dns.Conn, keepalive time.Duration) {
	idle := idleFor(keepalive)
	now := time.Now()
	t.poolMu.Lock()
	pool := t.pools[server]
	pooled := false
	if !t.closed && pool != nil && idle > 0 {
		select {
		case pool <- &idleConn{conn: conn, lastUsed: now, expires: now.Add(idle)}:
			pooled = true
		default:
		}
	}
	t.poolMu.Unlock()
	if !pooled {
		_ = conn.Close()
	}
}

// markAnswered records that server just answered and starts the warmer.
func (t *Transport) markAnswered(server string) {
	t.poolMu.Lock()
	defer t.poolMu.Unlock()
	if t.closed {
		return
	}
	t.lastOK[server] = time.Now()
	if !t.warming {
		t.warming = true
		go t.warm()
	}
}

// warm keeps one live idle connection per recently answering server until
// warmWindow passes without an answer, then closes its idle connections.
func (t *Transport) warm() {
	ticker := time.NewTicker(warmInterval)
	defer ticker.Stop()
	for {
		select {
		case <-t.closedCh:
			return
		case <-ticker.C:
		}
		t.poolMu.Lock()
		var servers, cold []string
		for server, at := range t.lastOK {
			if time.Since(at) < warmWindow {
				servers = append(servers, server)
			} else {
				delete(t.lastOK, server)
				cold = append(cold, server)
			}
		}
		done := len(servers) == 0
		if done {
			t.warming = false
		}
		t.poolMu.Unlock()
		// Idle connections left open can still carry server TCP keepalives that wake the radio
		for _, server := range cold {
			t.discardIdle(server)
		}
		if done {
			return
		}
		for _, server := range servers {
			t.warmServer(server)
		}
	}
}

// warmServer drops dead idle connections for server, pings the ones close to
// the server's learned idle close, and dials one if none are left. A failed
// dial stops warming the server until it answers again.
func (t *Transport) warmServer(server string) {
	t.poolMu.Lock()
	lifetime := t.lifetime[server]
	t.poolMu.Unlock()
	pool := t.poolFor(server)
	var idle []*idleConn
	for n := len(pool); n > 0; n-- {
		var c *idleConn
		select {
		case c = <-pool:
		default:
		}
		if c == nil {
			break
		}
		// A closed pool delivers nil forever. Checked ones are closed by putIdle.
		if c.conn == nil {
			break
		}
		idle = append(idle, c)
	}
	var live atomic.Int32
	var wg sync.WaitGroup
	for _, c := range idle {
		if !t.usable(server, c) {
			_ = c.conn.Close()
			continue
		}
		if lifetime < minPingLifetime || time.Since(c.lastUsed) < lifetime-pingLead {
			live.Add(1)
			t.putIdle(server, c)
			continue
		}
		// In parallel, so the last connection's query isn't delayed past the close
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !t.ping(c) {
				_ = c.conn.Close()
				return
			}
			live.Add(1)
			t.putIdle(server, c)
		}()
	}
	wg.Wait()
	if live.Load() > 0 {
		return
	}
	t.poolMu.Lock()
	// Lookups in flight return their connections to the pool when they finish
	if t.closed || t.inFlight[server] > 0 || time.Since(t.lastWarm[server]) < warmDialGap {
		t.poolMu.Unlock()
		return
	}
	t.lastWarm[server] = time.Now()
	t.poolMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), t.Timeout)
	conn, err := t.dialConn(ctx, server)
	cancel()
	if err != nil {
		t.poolMu.Lock()
		delete(t.lastOK, server)
		t.poolMu.Unlock()
		return
	}
	// Unknown keepalive until the first exchange on this connection.
	t.releaseConn(server, conn, -1)
}

// putIdle returns an already checked idle connection to the pool unchanged.
func (t *Transport) putIdle(server string, c *idleConn) {
	t.poolMu.Lock()
	pool := t.pools[server]
	pooled := false
	if !t.closed && pool != nil {
		select {
		case pool <- c:
			pooled = true
		default:
		}
	}
	t.poolMu.Unlock()
	if !pooled {
		_ = c.conn.Close()
	}
}

// discardIdle closes every idle connection for server.
func (t *Transport) discardIdle(server string) {
	t.poolMu.Lock()
	pool := t.pools[server]
	t.poolMu.Unlock()
	if pool == nil {
		return
	}
	for {
		select {
		case c := <-pool:
			// A closed pool delivers nil forever. Stop instead of spinning.
			if c == nil || c.conn == nil {
				return
			}
			_ = c.conn.Close()
		default:
			return
		}
	}
}

func (t *Transport) Close() error {
	t.poolMu.Lock()
	if t.closed {
		t.poolMu.Unlock()
		return nil
	}
	t.closed = true
	close(t.closedCh)
	pools := t.pools
	t.pools = make(map[string]chan *idleConn)
	t.poolMu.Unlock()

	for _, pool := range pools {
		close(pool)
		for c := range pool {
			if c != nil && c.conn != nil {
				_ = c.conn.Close()
			}
		}
	}
	return nil
}

var _ transport.Transport = (*Transport)(nil)
