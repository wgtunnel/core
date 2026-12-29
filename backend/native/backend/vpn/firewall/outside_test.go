package firewall

import (
	"go4.org/netipx"
	"net/netip"
	"slices"
	"testing"
)

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

var lan = pfx("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10")

func TestOutside(t *testing.T) {
	full := Scope{Routes: pfx("0.0.0.0/0", "::/0")}
	// A full tunnel with 192.168.0.0/16 excluded, as the client hands it over
	excluded := Scope{
		Routes:     pfx("0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/9", "192.128.0.0/11", "192.160.0.0/13", "192.169.0.0/16", "192.170.0.0/15", "192.172.0.0/14", "192.176.0.0/12", "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7", "196.0.0.0/6", "200.0.0.0/5", "208.0.0.0/4", "224.0.0.0/3"),
		Exceptions: pfx("192.168.0.0/16"),
	}
	split := Scope{Routes: pfx("10.0.0.0/8")}

	tests := []struct {
		name    string
		v4      bool
		scope   Scope
		local   []netip.Prefix
		ks, req bool
		want    []netip.Prefix
	}{
		{"full tunnel lets nothing out", true, full, nil, false, true, nil},
		{"full tunnel ignores sharing without the kill switch", true, full, lan, false, true, nil},
		{"full tunnel and kill switch: nothing, sharing or not", true, full, lan, true, true, nil},
		{"DisallowedIPs without the kill switch", true, excluded, nil, false, true, pfx("192.168.0.0/16")},
		{"DisallowedIPs are blocked by the kill switch", true, excluded, nil, true, true, nil},
		{"DisallowedIPs pass the kill switch where sharing covers them", true, excluded, lan, true, true, pfx("192.168.0.0/16")},
		{"DisallowedIPs pass only the shared part", true, excluded, pfx("192.168.1.0/24"), true, true, pfx("192.168.1.0/24")},
		{"isolated family without routes passes its exceptions only", false, Scope{Routes: pfx("0.0.0.0/0"), Exceptions: pfx("fd00::/8")}, nil, false, true, pfx("fd00::/8")},
		{"no tunnel, kill switch: sharing", true, Scope{}, lan, true, false, pfx("10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16")},
		{"no tunnel, kill switch, no sharing: nothing", true, Scope{}, nil, true, false, nil},
		{"split tunnel keeps its routes off the LAN under the kill switch", true, split, lan, true, false, pfx("169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16")},
		{"split tunnel guard passes everything but its routes", true, split, nil, false, true, pfx("0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Outside(tt.v4, tt.scope, tt.local, tt.ks, tt.req)
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGuestOutside(t *testing.T) {
	pfx := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	allows := func(set []netip.Prefix, addr string) bool {
		a := netip.MustParseAddr(addr)
		for _, p := range set {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	full := Scope{Routes: pfx("0.0.0.0/0", "::/0")}
	cases := []struct {
		name    string
		scope   Scope
		pass    []netip.Prefix
		v4, v6  bool
		allow   []string
		blocked []string
	}{
		{
			name: "no tunnel, nothing allowed", v4: true, v6: true,
			blocked: []string{"1.1.1.1", "192.168.1.10", "172.29.160.1", "2606:4700::1111", "fe80::1"},
		},
		{
			name: "no tunnel, LAN allowed", pass: pfx("192.168.0.0/16", "172.16.0.0/12"), v4: true, v6: true,
			allow:   []string{"192.168.1.10", "172.29.160.1"},
			blocked: []string{"1.1.1.1", "10.0.0.1"},
		},
		{
			name: "full tunnel keeps the guest off the LAN", scope: full, v4: true, v6: true,
			allow:   []string{"1.1.1.1", "2606:4700::1111"},
			blocked: []string{"192.168.1.10", "10.0.0.1", "172.29.160.1", "fe80::1", "169.254.1.1"},
		},
		{
			name: "full tunnel with LAN allowed", scope: full, pass: pfx("192.168.0.0/16"), v4: true, v6: true,
			allow:   []string{"1.1.1.1", "192.168.1.10"},
			blocked: []string{"10.0.0.1"},
		},
		{
			name: "split tunnel to a private subnet", scope: Scope{Routes: pfx("10.10.0.0/16")}, v4: true, v6: true,
			allow:   []string{"10.10.3.4"},
			blocked: []string{"10.11.0.1", "1.1.1.1"},
		},
		{
			name: "only v4 blocked leaves v6 open", v4: true, v6: false,
			allow:   []string{"2606:4700::1111", "fe80::1"},
			blocked: []string{"1.1.1.1"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := GuestOutside(c.scope, c.pass, c.v4, c.v6)
			for _, a := range c.allow {
				if !allows(got, a) {
					t.Errorf("%s blocked, want allowed (got %v)", a, got)
				}
			}
			for _, a := range c.blocked {
				if allows(got, a) {
					t.Errorf("%s allowed, want blocked (got %v)", a, got)
				}
			}
		})
	}
}

// What per-app split tunneling holds bypassed apps to with the kill switch on: the firewall's own
// pass set, so a bypass the firewall would drop is refused at once instead.
func TestKillSwitchOutside(t *testing.T) {
	share := pfx("10.99.0.0/24", "fd99::/64")
	excluded := Scope{Exceptions: pfx("10.99.0.0/24")}
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	b.RemovePrefix(netip.MustParsePrefix("10.99.0.0/24"))
	set, _ := b.IPSet()
	excluded.Routes = append(set.Prefixes(), netip.MustParsePrefix("::/0"))

	tests := []struct {
		name  string
		scope Scope
		local []netip.Prefix
		req   bool
		want  []netip.Prefix
	}{
		{"no tunnel: the shared networks", Scope{}, share, false, share},
		{"full tunnel keeps the LAN inside", Scope{Routes: pfx("0.0.0.0/0", "::/0")}, share, true, nil},
		{"Exclude LAN: the shared part of it", excluded, share, true, pfx("10.99.0.0/24")},
		{"nothing shared: nothing", excluded, nil, true, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := KillSwitchOutside(tt.scope, tt.local, tt.req, tt.req); !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPrivateRoutes(t *testing.T) {
	tests := []struct {
		name   string
		routes []netip.Prefix
		want   []netip.Prefix
	}{
		{"full tunnel", pfx("0.0.0.0/0", "::/0"), nil},
		{"corporate subnets", pfx("10.20.0.0/16", "fd00:1::/64", "8.8.8.0/24"), pfx("10.20.0.0/16", "fd00:1::/64")},
		{"next to a default route", pfx("0.0.0.0/0", "192.168.50.0/24"), pfx("192.168.50.0/24")},
		{"partly private", pfx("10.0.0.0/7"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := PrivateRoutes(Scope{Routes: tt.routes})
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
