package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/transport"
)

type Transport struct {
	URLs        []string // full URLs, should be pre-resolved
	ServerName  string   // SNI + Host header
	Timeout     time.Duration
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// TLSConfig replaces the default TLS settings when set.
	TLSConfig *tls.Config

	mu     sync.Mutex
	client *http.Client
}

func New(rawURLs []string, serverName string) *Transport {
	return &Transport{
		URLs:       rawURLs,
		ServerName: serverName,
		Timeout:    5 * time.Second,
	}
}

func (t *Transport) Type() string { return "doh" }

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
	}
	if t.DialContext != nil {
		tr.DialContext = t.DialContext
	}
	t.client = &http.Client{
		Timeout:   t.Timeout,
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

func (t *Transport) exchangeOne(ctx context.Context, wire []byte, rawURL string) (*dns.Msg, error) {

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
