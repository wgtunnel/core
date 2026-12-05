package util

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	wireproxyawg "github.com/artem-russkikh/wireproxy-awg"
)

// Amnezia keys reported by name only, values are never logged
var amneziaKeys = []string{
	"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
	"i1", "i2", "i3", "i4", "i5", "headerprotectionkey", "contentpaddingaddition",
}

// ConfigSummary describes which features a config uses without addresses, keys or names,
// so a log shows the setup without asking the user for it.
func ConfigSummary(conf *wireproxyawg.Configuration, settings string, multihop bool) string {
	if conf == nil || conf.Device == nil {
		return "config: none"
	}
	d := conf.Device
	var v4, v6 int
	for _, a := range d.Address {
		if a.Is4() {
			v4++
		} else {
			v6++
		}
	}
	var routes, psk, keepalive int
	var full []string
	endpoints := map[string]int{}
	for _, p := range d.Peers {
		routes += len(p.AllowedIPs)
		for _, r := range p.AllowedIPs {
			if r.Bits() == 0 {
				full = append(full, family(r.Addr()))
			}
		}
		if p.PreSharedKey != "" {
			psk++
		}
		if p.KeepAlive != "" && p.KeepAlive != "0" {
			keepalive++
		}
		endpoints[endpointKind(p.Endpoint)]++
	}
	slices.Sort(full)
	return fmt.Sprintf(
		"config: peers=%d endpoints=%s addr=v4:%d,v6:%d fullTunnel=%s allowedIPs=%d psk=%d keepalive=%d mtu=%d dns=%d search=%d listenPort=%t multihop=%t amnezia=%s%s",
		len(d.Peers), kinds(endpoints), v4, v6, orNone(slices.Compact(full)), routes, psk, keepalive,
		d.MTU, len(d.DNS), len(d.SearchDomains), d.ListenPort != nil, multihop,
		orNone(amneziaKeysIn(settings)), proxySummary(conf),
	)
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "v4"
	}
	return "v6"
}

func endpointKind(ep *string) string {
	if ep == nil || *ep == "" {
		return "none"
	}
	host, _, err := net.SplitHostPort(*ep)
	if err != nil {
		return "invalid"
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "hostname"
	}
	return family(a)
}

func kinds(m map[string]int) string {
	var out []string
	for k, n := range m {
		out = append(out, fmt.Sprintf("%s:%d", k, n))
	}
	slices.Sort(out)
	return orNone(out)
}

func amneziaKeysIn(settings string) []string {
	var found []string
	for _, line := range strings.Split(settings, "\n") {
		key, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if slices.Contains(amneziaKeys, key) && !slices.Contains(found, key) {
			found = append(found, key)
		}
	}
	slices.Sort(found)
	return found
}

func proxySummary(conf *wireproxyawg.Configuration) string {
	var out []string
	for _, r := range conf.Routines {
		switch c := r.(type) {
		case *wireproxyawg.Socks5Config:
			out = append(out, fmt.Sprintf("socks5(bind=%s auth=%t socks4=%t)", bindScope(c.BindAddress), c.Username != "", c.AllowSocks4))
		case *wireproxyawg.HTTPConfig:
			out = append(out, fmt.Sprintf("http(bind=%s auth=%t)", bindScope(c.BindAddress), c.Username != ""))
		}
	}
	if len(out) == 0 {
		return ""
	}
	return " proxies=" + strings.Join(out, ",")
}

// bindScope reports who can reach a proxy, not its address
func bindScope(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "invalid"
	}
	a, err := netip.ParseAddr(host)
	switch {
	case err != nil:
		return "invalid"
	case a.IsLoopback():
		return "loopback"
	case a.IsUnspecified():
		return "all"
	default:
		return "interface"
	}
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ",")
}
