package ddr

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/wgtunnel/backend/dns/transport"
)

// queryName is the special use name of RFC 9462 section 4.
const queryName = "_dns.resolver.arpa."

const (
	protoDoH = "doh"
	protoDoT = "dot"
)

// Designation is one encrypted resolver a plain resolver points to, at one
// address.
type Designation struct {
	Proto  string // doh or dot
	Target string // TLS server name, no trailing dot
	Addr   netip.AddrPort
	Path   string // DoH path, empty for DoT
	// Resolver is the plain resolver that named this designation.
	Resolver netip.Addr
}

// Opportunistic reports whether the designation may be used without a
// certificate naming the plain resolver: only for a private resolver address
// that is also the address of the encrypted one (RFC 9462 section 4.2).
func (d Designation) Opportunistic() bool {
	return d.Addr.Addr() == d.Resolver && isPrivate(d.Resolver)
}

func (d Designation) String() string {
	return fmt.Sprintf("%s %s at %s", d.Proto, d.Target, d.Addr)
}

func isPrivate(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback()
}

// discover asks one plain resolver for its designated resolvers. The result
// is ordered by SVCB priority and keeps only what this client can speak.
// ttl is the lowest record TTL, zero when there are no records.
func discover(ctx context.Context, plain transport.Transport, resolver netip.Addr) ([]Designation, time.Duration, error) {
	q := new(dns.Msg)
	q.SetQuestion(queryName, dns.TypeSVCB)
	q.RecursionDesired = true
	resp, err := exchange(ctx, plain, q)
	if err != nil {
		return nil, 0, err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, 0, nil
	}

	var records []*dns.SVCB
	var ttl time.Duration
	for _, rr := range resp.Answer {
		s, ok := rr.(*dns.SVCB)
		// Priority 0 is AliasMode, which carries no parameters to use.
		if !ok || s.Priority == 0 || !strings.EqualFold(s.Hdr.Name, queryName) {
			continue
		}
		records = append(records, s)
		if t := time.Duration(s.Hdr.Ttl) * time.Second; ttl == 0 || t < ttl {
			ttl = t
		}
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].Priority < records[j].Priority })

	var out []Designation
	for _, s := range records {
		target := strings.TrimSuffix(strings.ToLower(s.Target), ".")
		if target == "" || strings.HasSuffix(target, "resolver.arpa") {
			continue
		}
		var (
			alpn      []string
			port      uint16
			path      string
			addrs     []netip.Addr
			mandatory []dns.SVCBKey
		)
		for _, kv := range s.Value {
			switch v := kv.(type) {
			case *dns.SVCBAlpn:
				alpn = v.Alpn
			case *dns.SVCBPort:
				port = v.Port
			case *dns.SVCBDoHPath:
				path = v.Template
			case *dns.SVCBIPv4Hint:
				addrs = appendIPs(addrs, v.Hint)
			case *dns.SVCBIPv6Hint:
				addrs = appendIPs(addrs, v.Hint)
			case *dns.SVCBMandatory:
				mandatory = v.Code
			}
		}
		if !understood(mandatory) {
			continue
		}
		if len(addrs) == 0 {
			addrs = additionalAddrs(resp, s.Target)
		}
		if len(addrs) == 0 {
			addrs = lookup(ctx, plain, s.Target)
		}

		for _, proto := range protocols(alpn, path) {
			p := port
			if p == 0 {
				p = defaultPort(proto)
			}
			d := Designation{Proto: proto, Target: target, Resolver: resolver}
			if proto == protoDoH {
				d.Path = dohPath(path)
			}
			for _, a := range addrs {
				d.Addr = netip.AddrPortFrom(a, p)
				out = append(out, d)
			}
		}
	}
	return out, ttl, nil
}

// protocols maps ALPN ids to the transports this client has, in the record's
// own order. DoH needs a usable dohpath.
func protocols(alpn []string, path string) []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range alpn {
		var proto string
		switch a {
		case "h2":
			if dohPath(path) == "" {
				continue
			}
			proto = protoDoH
		case "dot":
			proto = protoDoT
		default:
			continue // doq, h3
		}
		if !seen[proto] {
			seen[proto] = true
			out = append(out, proto)
		}
	}
	return out
}

func defaultPort(proto string) uint16 {
	if proto == protoDoT {
		return 853
	}
	return 443
}

// dohPath turns a dohpath URI template such as "/dns-query{?dns}" into the
// path queries are posted to. Templates with other variables are not usable.
func dohPath(template string) string {
	p := strings.Replace(template, "{?dns}", "", 1)
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "{}") {
		return ""
	}
	return p
}

// understood reports whether every mandatory key is one this client handles.
func understood(keys []dns.SVCBKey) bool {
	for _, k := range keys {
		switch k {
		case dns.SVCB_ALPN, dns.SVCB_PORT, dns.SVCB_IPV4HINT, dns.SVCB_IPV6HINT, dns.SVCB_DOHPATH:
		default:
			return false
		}
	}
	return true
}

func appendIPs(out []netip.Addr, ips []net.IP) []netip.Addr {
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out
}

func additionalAddrs(resp *dns.Msg, target string) []netip.Addr {
	return addrsFor(resp.Extra, target)
}

func addrsFor(rrs []dns.RR, name string) []netip.Addr {
	var out []netip.Addr
	for _, rr := range rrs {
		if !strings.EqualFold(rr.Header().Name, name) {
			continue
		}
		switch v := rr.(type) {
		case *dns.A:
			out = appendIPs(out, []net.IP{v.A})
		case *dns.AAAA:
			out = appendIPs(out, []net.IP{v.AAAA})
		}
	}
	return out
}

// resendAfter are the delays at which a plain query is sent again while no
// answer has come. The first query of a tunnel often leaves before the
// handshake is done and is lost, and plain DNS over UDP has no retransmit
// of its own short of the whole timeout.
var resendAfter = []time.Duration{300 * time.Millisecond, 1 * time.Second}

// exchange sends q, again at each resendAfter delay, and returns the first
// answer.
func exchange(ctx context.Context, plain transport.Transport, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		resp *dns.Msg
		err  error
	}
	results := make(chan result, len(resendAfter)+1)
	send := func() {
		resp, err := plain.Exchange(ctx, q.Copy())
		results <- result{resp, err}
	}
	go send()
	pending := 1

	var lastErr error
	start := time.Now()
	for i := 0; ; {
		var resend <-chan time.Time
		if i < len(resendAfter) {
			resend = time.After(time.Until(start.Add(resendAfter[i])))
		}
		select {
		case r := <-results:
			pending--
			if r.err == nil {
				return r.resp, nil
			}
			lastErr = r.err
			if pending == 0 && i >= len(resendAfter) {
				return nil, lastErr
			}
		case <-resend:
			i++
			pending++
			go send()
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return nil, lastErr
		}
	}
}

// lookup resolves a target that came without address hints.
func lookup(ctx context.Context, plain transport.Transport, target string) []netip.Addr {
	var out []netip.Addr
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(target), qt)
		q.RecursionDesired = true
		resp, err := exchange(ctx, plain, q)
		if err != nil || resp.Rcode != dns.RcodeSuccess {
			continue
		}
		for _, rr := range resp.Answer {
			switch v := rr.(type) {
			case *dns.A:
				out = appendIPs(out, []net.IP{v.A})
			case *dns.AAAA:
				out = appendIPs(out, []net.IP{v.AAAA})
			}
		}
	}
	return out
}
