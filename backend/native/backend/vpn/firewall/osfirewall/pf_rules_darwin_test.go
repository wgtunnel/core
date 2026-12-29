// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build pfrules && darwin

package osfirewall

import (
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"github.com/wgtunnel/backend/vpn/firewall"
)

// TestPFRulesParse has pfctl parse the anchor for each firewall state, without loading it.
// Root on macOS: go test -c -tags pfrules ./vpn/firewall/osfirewall && sudo ./osfirewall.test
func TestPFRulesParse(t *testing.T) {
	p := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	lan := p("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10")
	tests := []struct {
		name       string
		scope      firewall.Scope
		local      []netip.Prefix
		ks, r4, r6 bool
		vm         []string
		want       []string
		dontWant   []string
	}{
		{
			name:  "full tunnel, kill switch off, DisallowedIPs",
			scope: firewall.Scope{Routes: p("0.0.0.0/1", "128.0.0.0/1", "::/0"), Exceptions: p("192.168.0.0/16")},
			local: lan,
			r4:    true, r6: true,
			want:     []string{"192.168.0.0/16"},
			dontWant: []string{"10.0.0.0/8"},
		},
		{
			name:  "kill switch, no tunnel, sharing",
			local: lan,
			ks:    true,
			want:  []string{"10.0.0.0/8", "fe80::/10"},
		},
		{
			name:  "kill switch, full tunnel without DisallowedIPs",
			scope: firewall.Scope{Routes: p("0.0.0.0/0", "::/0")},
			local: lan,
			ks:    true, r4: true, r6: true,
			dontWant: []string{"10.0.0.0/8"},
		},
		{
			name:     "split tunnel guard",
			scope:    firewall.Scope{Routes: p("10.0.0.0/8")},
			r4:       true,
			want:     []string{"11.0.0.0/8", "128.0.0.0/1"},
			dontWant: []string{"10.0.0.0/8 "},
		},
		{
			name:     "virtual NIC",
			scope:    firewall.Scope{Routes: p("0.0.0.0/0")},
			r4:       true,
			vm:       []string{"bridge100"},
			want:     []string{"pass in quick on bridge100 from any to ! <wgtunnel_private>", "table <wgtunnel_private>"},
			dontWant: []string{"to <wgtunnel_guest_routes>", "from port { 67, 68 }"},
		},
		{
			name:  "virtual NIC, corporate subnet in the tunnel",
			scope: firewall.Scope{Routes: p("0.0.0.0/0", "10.20.0.0/16", "fd00:1::/64")},
			ks:    true, r4: true, r6: true,
			vm: []string{"bridge100"},
			want: []string{
				"table <wgtunnel_guest_routes> persist { 10.20.0.0/16, fd00:1::/64 }",
				"pass in quick on bridge100 from any to <wgtunnel_guest_routes> flags any keep state (if-bound)",
				"pass in quick on bridge100 proto udp from port 68 to { 255.255.255.255, (bridge100) } port 67 keep state (if-bound)",
				"pass out quick on bridge100 proto udp from port 67 to port 68 keep state (if-bound)",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &DarwinFirewall{v6Available: true, tunName: "utun9", scope: tt.scope, localNets: tt.local, vmIfaces: tt.vm}
			f.persistKillSwitch.Store(tt.ks)
			f.tunnelReqV4.Store(tt.r4)
			f.tunnelReqV6.Store(tt.r6)
			rules := f.buildRules(tt.r4 || tt.ks, tt.r6 || tt.ks)
			t.Logf("\n%s", rules)
			for _, w := range tt.want {
				if !strings.Contains(rules, w) {
					t.Errorf("missing %q", w)
				}
			}
			for _, w := range tt.dontWant {
				if strings.Contains(rules, w) {
					t.Errorf("unexpected %q", w)
				}
			}
			cmd := exec.Command("pfctl", "-a", "wgtunnel-parse-test", "-nf", "-")
			cmd.Stdin = strings.NewReader(rules)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("pfctl rejected the ruleset: %v\n%s", err, out)
			}
		})
	}
}
