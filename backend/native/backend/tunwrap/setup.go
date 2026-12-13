package tunwrap

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/wgtunnel/backend/dns/status"
	"github.com/wgtunnel/backend/dns/transport"
	"github.com/wgtunnel/backend/dns/transport/ddr"
	"github.com/wgtunnel/backend/dns/transport/doh"
	"github.com/wgtunnel/backend/dns/transport/dot"
	"github.com/wgtunnel/backend/dns/transport/plain"
	"github.com/wgtunnel/backend/dns/transport/resolve"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/tunwrap/dns"
)

// Setup builds the hijack DNS engine.
// local may be nil unless cfg needs local (defaultTransport=="local" or LocalSuffixes).
// dial, when set, is used for doh/dot/plain upstreams (lockdown/proxy netstack).
// resolverDial is dial for the backend's own plain lookups (cfg.UpstreamResolver,
// ddr resolvers), which the caller keeps out of the hijack.
// pathMTU sizes FakeDNS plain EDNS0; 0 uses plain.DefaultEDNSSize.
func Setup(cfg *dns.TunnelDNSConfig, local transport.Transport, dial, resolverDial DialContextFunc, pathMTU int) (*dns.Engine, error) {
	if cfg == nil {
		return nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	splitTunnel := isSplitTunnelMode(cfg)
	needLocal := cfg.DefaultTransport == "local" || len(cfg.LocalSuffixes) > 0 || splitTunnel
	if needLocal && local == nil {
		return nil, fmt.Errorf("dns: local transport required")
	}

	eng := dns.NewEngine()
	if local != nil {
		eng.RegisterTransport("local", local)
	}

	// Tunnel/encrypted transport tag, may equal "local" for all local mode.
	tunnelTransport := cfg.DefaultTransport
	upstreamDial, err := upstreamDialer(cfg, dial, resolverDial, pathMTU)
	if err != nil {
		return nil, err
	}
	// track registers the tunnel transport with its status kept. The upstream
	// address is filled in from the connections the transport opens.
	track := func(t transport.Transport, up status.Upstream) *status.Tracked {
		tracked := status.Track(cfg.DefaultTransport, t, up)
		eng.RegisterTransport(cfg.DefaultTransport, tracked)
		eng.SetStatusSource(tracked.Status, tracked.SetListener)
		return tracked
	}
	switch cfg.DefaultTransport {
	case "doh":
		t := doh.New(cfg.Upstream, cfg.ServerName)
		tracked := track(t, status.Upstream{Protocol: "doh", Server: cfg.ServerName, Security: status.Authenticated})
		t.DialContext = tracked.RecordDial(upstreamDial)
		surveyOnAnswer(tracked, cfg.UpstreamResolver, cfg.ServerName, resolverDial, pathMTU)
	case "dot":
		t := dot.New(cfg.Upstream, cfg.ServerName)
		tracked := track(t, status.Upstream{Protocol: "dot", Server: cfg.ServerName, Security: status.Authenticated})
		t.DialContext = tracked.RecordDial(upstreamDial)
		surveyOnAnswer(tracked, cfg.UpstreamResolver, cfg.ServerName, resolverDial, pathMTU)
	case "plain":
		t := plain.New(cfg.Upstream, "udp")
		t.UDPSize = plain.EDNSSizeForMTU(pathMTU)
		tracked := track(t, status.Upstream{Protocol: "plain", Security: status.Unencrypted})
		t.DialContext = tracked.RecordDial(dial)
		surveyOnAnswer(tracked, cfg.Upstream, "", resolverDial, pathMTU)
	case "ddr":
		t := ddrTransport(cfg, dial, resolverDial, pathMTU)
		t.OnChange = track(t, status.Upstream{}).Changed
	case "local":
		// only "local"
		eng.SetStatusSource(func() status.Status {
			return status.Status{
				Mode:     "local",
				Upstream: status.Upstream{Protocol: "system", Security: status.Unencrypted},
				Healthy:  true,
			}
		}, nil)
	}

	// final transport and optional suffix rules.
	finalTransport := cfg.DefaultTransport
	suffixTransport := "local"
	if splitTunnel {
		// Inverse split handled later
		if tunnelTransport == "local" {
			return nil, fmt.Errorf("dns: splitMode=tunnel requires a non-local defaultTransport")
		}
		finalTransport = "local"
		suffixTransport = tunnelTransport
	}

	router := dns.NewSimpleRouter(eng, finalTransport, killSwitchGate(cfg))
	if len(cfg.LocalSuffixes) > 0 {
		router.AddRule(dns.Rule{
			Domains:      append([]string(nil), cfg.LocalSuffixes...),
			Transport:    suffixTransport,
			DisableCache: true,
		})
		log.Debug(
			"DnsSetup",
			"split suffixes=%v suffixTransport=%s defaultTransport=%s splitMode=%q foreign=%q",
			cfg.LocalSuffixes,
			suffixTransport,
			finalTransport,
			cfg.SplitMode,
			cfg.ForeignDNSPolicy,
		)
	}
	eng.SetRouter(router)
	return eng, nil
}

func isSplitTunnelMode(cfg *dns.TunnelDNSConfig) bool {
	if cfg == nil || len(cfg.LocalSuffixes) == 0 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(cfg.SplitMode), "tunnel")
}

// upstreamDialer returns dial, or when cfg.UpstreamResolver is set, a dialer
// that resolves upstream hostnames by plain DNS to those servers over
// resolverDial.
func upstreamDialer(cfg *dns.TunnelDNSConfig, dial, resolverDial DialContextFunc, pathMTU int) (DialContextFunc, error) {
	if len(cfg.UpstreamResolver) == 0 {
		return dial, nil
	}
	servers := make([]string, 0, len(cfg.UpstreamResolver))
	for _, r := range cfg.UpstreamResolver {
		ap, err := dns.ParseResolverAddr(r)
		if err != nil {
			return nil, err
		}
		servers = append(servers, ap.String())
	}
	resolver := plain.New(servers, "udp")
	resolver.UDPSize = plain.EDNSSizeForMTU(pathMTU)
	resolver.DialContext = resolverDial
	log.Debug("DnsSetup", "upstream hostnames resolved via %d plain server(s)", len(servers))
	return resolve.NewDialer(resolver, resolve.DialFunc(dial), true).DialContext, nil
}

// ddrTransport asks the plain resolvers in cfg.Upstream for their designated
// encrypted resolver. Plain queries go over resolverDial, encrypted over dial.
func ddrTransport(cfg *dns.TunnelDNSConfig, dial, resolverDial DialContextFunc, pathMTU int) *ddr.Transport {
	newPlain := func(servers []string) *plain.Transport {
		t := plain.New(servers, "udp")
		t.UDPSize = plain.EDNSSizeForMTU(pathMTU)
		t.DialContext = resolverDial
		return t
	}
	var (
		all       []string
		resolvers []ddr.Resolver
	)
	for _, u := range cfg.Upstream {
		ap, err := dns.ParseResolverAddr(u)
		if err != nil {
			continue // Validate already rejected these
		}
		all = append(all, ap.String())
		resolvers = append(resolvers, ddr.Resolver{Addr: ap.Addr(), Plain: newPlain([]string{ap.String()})})
	}
	t := ddr.New(resolvers, newPlain(all), ddr.DialFunc(dial))
	// Optional for ddr: the one designated resolver the user accepts.
	t.ServerName = strings.TrimSpace(cfg.ServerName)
	return t
}

// surveyTimeout bounds the one-off check behind the hints of non-ddr modes.
const surveyTimeout = 10 * time.Second

// surveyOnAnswer checks the tunnel's plain DNS servers once DNS works: which
// of them do not answer, and whether they designate an encrypted server
// other than inUse. The result is reported as hints only, nothing changes.
func surveyOnAnswer(tracked *status.Tracked, servers []string, inUse string, resolverDial DialContextFunc, pathMTU int) {
	var resolvers []ddr.Resolver
	for _, s := range servers {
		ap, err := dns.ParseResolverAddr(s)
		if err != nil {
			continue
		}
		p := plain.New([]string{ap.String()}, "udp")
		p.UDPSize = plain.EDNSSizeForMTU(pathMTU)
		p.DialContext = resolverDial
		resolvers = append(resolvers, ddr.Resolver{Addr: ap.Addr(), Plain: p})
	}
	if len(resolvers) == 0 {
		return
	}
	tracked.OnAnswer = func() {
		ctx, cancel := context.WithTimeout(context.Background(), surveyTimeout)
		defer cancel()
		designated, unreachable := ddr.Survey(ctx, resolvers)
		var hints []status.Hint
		if designated != "" && !strings.EqualFold(designated, strings.TrimSuffix(inUse, ".")) {
			hints = append(hints, status.Hint{Code: status.HintDDRAvailable, Value: designated})
		}
		for _, a := range unreachable {
			hints = append(hints, status.Hint{Code: status.HintResolverUnreachable, Value: a.String()})
		}
		log.Debug("DnsSetup", "survey: designated=%q unreachable=%v", designated, unreachable)
		tracked.SetHints(hints)
	}
}
