package tunwrap

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/wgtunnel/backend/bootstrap/bypass"
	"github.com/wgtunnel/backend/dns/transport"
	platform "github.com/wgtunnel/backend/dns/transport/local"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/tunwrap/dns"
	"github.com/wgtunnel/backend/tunwrap/ownflows"
	wrap "github.com/wgtunnel/backend/tunwrap/tun"
)

// DialContextFunc dials through the tunnel stack (netstack) or the OS.
type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

// MaybeWrapTUN wraps with OS-dialed upstreams bound to the tunnel network when routes
// (the tunnel's AllowedIPs) cover them, see bypass.TunnelDialer.
func MaybeWrapTUN(base tun.Device, dnsConfigJSON string, routes []netip.Prefix) (tun.Device, error) {
	return MaybeWrapTUNDial(base, dnsConfigJSON, bypass.TunnelDialer(routes).DialContext)
}

// MaybeWrapTUNDial is MaybeWrapTUN with an optional tunnel dialer so FakeDNS
// upstream queries go through WG (netstack) or the tunnel-bound OS dialer.
func MaybeWrapTUNDial(base tun.Device, dnsConfigJSON string, dial DialContextFunc) (tun.Device, error) {
	if strings.TrimSpace(dnsConfigJSON) == "" {
		log.Debug("TunnelDNS", "tunnel dns: off")
		return base, nil
	}
	cfg, err := dns.ParseTunnelDNSConfig(dnsConfigJSON)
	if err != nil {
		base.Close()
		return nil, err
	}
	if cfg == nil {
		return base, nil
	}
	log.Debug("TunnelDNS", "%s", cfg.Summary())

	var local transport.Transport
	if needsLocal(cfg) {
		local = platform.NewLocalTransport()
	}

	pathMTU, err := base.MTU()
	if err != nil || pathMTU <= 0 {
		pathMTU = 1280
	}
	// Connections the engine opens itself are exempt from the hijack: lookups
	// to the upstream resolver would loop through the transport being
	// resolved, and Block would drop a DoT upstream that has no literal IP.
	ownFlows := ownflows.New()
	if dial != nil {
		dial = ownFlows.Wrap(dial)
	}
	engine, err := Setup(cfg, local, dial, pathMTU)
	if err != nil {
		base.Close()
		return nil, err
	}
	if engine == nil {
		return base, nil
	}

	// Setting to prevent repeat hijacking of plain tunnel dns for the configured addresses
	var passthrough, passthroughDoT []netip.Addr
	switch cfg.DefaultTransport {
	case "plain":
		passthrough = wrap.UpstreamIPs(cfg.Upstream)
	case "dot":
		passthroughDoT = wrap.UpstreamIPs(cfg.Upstream)
	}

	ft, err := wrap.NewWrapperTUN(
		base,
		engine,
		cfg.FakeDNS,
		cfg.FakeDNSV6,
		cfg.ForeignDNSPolicy,
		cfg.LocalSuffixes,
		passthrough,
		passthroughDoT,
		ownFlows,
	)
	if err != nil {
		_ = engine.Close()
		base.Close()
		return nil, err
	}
	return ft, nil
}

func needsLocal(cfg *dns.TunnelDNSConfig) bool {
	if cfg == nil {
		return false
	}
	if cfg.DefaultTransport == "local" || len(cfg.LocalSuffixes) > 0 {
		return true
	}
	// Inverse split always needs local
	return strings.EqualFold(strings.TrimSpace(cfg.SplitMode), "tunnel")
}
