package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/transport"
	"github.com/wgtunnel/backend/log"
)

// idleConnTimeout closes idle connections before servers usually drop them
// so a lookup rarely lands on one the server closed.
const idleConnTimeout = 20 * time.Second

// reusedReplyTimeout is the shortest wait on a reused connection that died silently,
// so a fresh connection still fits in the attempt. Slow links wait longer, see RTT.
const reusedReplyTimeout = 2 * time.Second

type Transport struct {
	URLs        []string // full URLs, should be pre-resolved
	ServerName  string   // SNI + Host header
	Timeout     time.Duration
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// TLSConfig replaces the default TLS settings when set.
	TLSConfig *tls.Config

	mu     sync.Mutex
	client *http.Client
	rtt    transport.RTT
}

func New(rawURLs []string, serverName string) *Transport {
	return &Transport{
		URLs:       rawURLs,
		ServerName: serverName,
		Timeout:    5 * time.Second,
	}
}

func (t *Transport) Type() string { return "doh" }

func (t *Transport) QueryTimeout() time.Duration {
	return t.rtt.QueryTimeout(transport.DefaultQueryTimeout)
}

// httpClient returns the shared http.Client, creating it on first use. Safe to call
// concurrently with Close()
func (t *Transport) httpClient() *http.Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.client != nil {
		return t.client
	}
	// Custom TLSClientConfig disables Go's automatic HTTP/2. ForceAttemptHTTP2
	// enables ALPN h2 when the server supports it, fixing servers that are HTTP2 only
	tlsConfig := &tls.Config{
		ServerName: t.ServerName,
		MinVersion: tls.VersionTLS12,
	}
	if t.TLSConfig != nil {
		tlsConfig = t.TLSConfig.Clone()
	}
	tr := &http.Transport{
		TLSClientConfig:   tlsConfig,
		ForceAttemptHTTP2: true,
		IdleConnTimeout:   idleConnTimeout,
	}
	if t.DialContext != nil {
		tr.DialContext = t.DialContext
	}
	// The request context sets the real deadline, see QueryTimeout
	t.client = &http.Client{
		Timeout:   transport.MaxQueryTimeout,
		Transport: tr,
	}
	return t.client
}

func (t *Transport) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if len(t.URLs) == 0 {
		return nil, fmt.Errorf("doh: no urls configured")
	}

	wire, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("doh: pack: %w", err)
	}

	var lastErr error
	for i, rawURL := range t.URLs {
		attemptCtx, cancel := transport.PerAttemptContext(ctx, len(t.URLs)-i)
		out, err := t.exchangeOne(attemptCtx, wire, rawURL)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		return out, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("doh: all urls failed")
	}
	return nil, lastErr
}

// exchangeOne gives a reused connection the stall timeout to answer. HTTP/2 keeps
// a connection that stops answering, so it is closed here and the query retried once.
func (t *Transport) exchangeOne(ctx context.Context, wire []byte, rawURL string) (*dns.Msg, error) {
	var conn atomic.Pointer[net.Conn]
	var reused atomic.Bool
	var wrote atomic.Int64
	var connecting atomic.Int64
	trace := &httptrace.ClientTrace{
		// A connect takes one round trip, so a slow link is measured even when the lookup
		// then runs out of time
		ConnectStart: func(string, string) { connecting.Store(time.Now().UnixNano()) },
		ConnectDone: func(_, _ string, err error) {
			if s := connecting.Load(); s != 0 && err == nil {
				t.rtt.Observe(time.Duration(time.Now().UnixNano() - s))
			}
		},
		GotConn: func(info httptrace.GotConnInfo) {
			conn.Store(&info.Conn)
			reused.Store(info.Reused)
		},
		WroteRequest: func(httptrace.WroteRequestInfo) { wrote.Store(time.Now().UnixNano()) },
		GotFirstResponseByte: func() {
			if w := wrote.Load(); w != 0 {
				t.rtt.Observe(time.Duration(time.Now().UnixNano() - w))
			}
		},
	}
	reusedCtx, cancel := context.WithCancel(httptrace.WithClientTrace(ctx, trace))
	timer := time.AfterFunc(t.rtt.StallTimeout(reusedReplyTimeout), func() {
		if reused.Load() {
			cancel()
		}
	})
	out, err := t.post(reusedCtx, wire, rawURL)
	timer.Stop()
	cancel()
	if err == nil || !reused.Load() || ctx.Err() != nil {
		return out, err
	}
	log.Debug("DoH", "reused connection failed, retrying on a new one: %v", err)
	_ = (*conn.Load()).Close()
	return t.post(ctx, wire, rawURL)
}

func (t *Transport) post(ctx context.Context, wire []byte, rawURL string) (*dns.Msg, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("doh: request %s: %w", transport.RedactCredentials(rawURL), err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	if t.ServerName != "" {
		req.Host = t.ServerName
	}

	resp, err := t.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("doh: do %s: %w", transport.RedactCredentials(rawURL), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: status %d from %s", resp.StatusCode, transport.RedactCredentials(rawURL))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return nil, fmt.Errorf("doh: read %s: %w", transport.RedactCredentials(rawURL), err)
	}

	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, fmt.Errorf("doh: unpack %s: %w", transport.RedactCredentials(rawURL), err)
	}
	return out, nil
}

func (t *Transport) Close() error {
	t.mu.Lock()
	client := t.client
	t.client = nil
	t.mu.Unlock()

	if client != nil {
		client.CloseIdleConnections()
		if tr, ok := client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
	return nil
}

var _ transport.Transport = (*Transport)(nil)
