// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build nstest && linux

package osfirewall

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/wgtunnel/backend/vpn/firewall/mark"
)

// TestNSFindRule checks that every rule the firewall adds once is found again after the kernel
// hands it back, so re-enabling doesn't stack copies. The library reads the socket match back
// without it, which is why the WireGuard inbound rule carries a tag.
func TestNSFindRule(t *testing.T) {
	conn := &nftables.Conn{}
	for _, fam := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		tb := conn.AddTable(&nftables.Table{Family: fam, Name: "findrule"})
		pol := nftables.ChainPolicyAccept
		in := conn.AddChain(&nftables.Chain{
			Name: "input", Table: tb, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: &pol,
		})
		out := conn.AddChain(&nftables.Chain{
			Name: "output", Table: tb, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Policy: &pol,
		})
		nt := &nftable{Proto: fam, Filter: tb}
		rules := map[string]*nftables.Rule{
			"established": establishedRule(tb, in),
			"loopback":    loopbackRule(tb, in),
			"wg inbound":  wireGuardInboundRule(tb, in),
			"fwmark":      createFwmarkRule(tb, out, mark.LinuxBypassMarkNum),
			"tunnel oif":  tunnelOifAcceptRule(tb, out, "wgtund11"),
			"dhcp":        dhcpRules(nt, out)[0],
			"icmp error":  icmpErrorRule(nt, out),
			"drop":        createDropRule(tb, out),
		}
		for _, r := range rules {
			conn.AddRule(r)
		}
		if err := conn.Flush(); err != nil {
			t.Fatal(err)
		}
		for name, r := range rules {
			got, err := findRule(conn, r)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil {
				t.Errorf("family %d: %s rule not found after adding it", fam, name)
			}
		}
		conn.DelTable(tb)
		_ = conn.Flush()
	}
}

// ruleKey describes a rule by its tag and expressions, counters left out.
func ruleKey(r *nftables.Rule) string {
	var b strings.Builder
	b.Write(r.UserData)
	for _, e := range r.Exprs {
		if _, ok := e.(*expr.Counter); ok {
			continue
		}
		fmt.Fprintf(&b, "|%+v", reflect.Indirect(reflect.ValueOf(e)).Interface())
	}
	return b.String()
}

// chainRules lists the firewall's rules as "family chain key", for the chains it owns.
func chainRules(t *testing.T, f *LinuxFirewall) []string {
	t.Helper()
	var out []string
	for _, table := range f.getTables() {
		if table.Filter == nil {
			continue
		}
		for _, name := range []string{chainNameInput, chainNameOutput, chainNameForward} {
			chain, err := getChainFromTable(f.conn, table.Filter, name)
			if err != nil {
				t.Fatalf("get %s chain: %v", name, err)
			}
			rules, err := f.conn.GetRules(table.Filter, chain)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rules {
				out = append(out, fmt.Sprintf("%v %s %s", table.Proto, name, ruleKey(r)))
			}
		}
	}
	return out
}

// duplicates lists the rules that appear more than once.
func duplicates(rules []string) []string {
	var dup []string
	seen := map[string]bool{}
	for _, r := range rules {
		if seen[r] {
			dup = append(dup, r)
		}
		seen[r] = true
	}
	return dup
}

// TestNSNoStacking turns the kill switch on, off and on again and adds the tunnel twice: every
// rule must still be there once.
func TestNSNoStacking(t *testing.T) {
	fw, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Disable()
	lf := fw.(*LinuxFirewall)
	for range 2 {
		if err := fw.SetIndependentLockdown(true); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := lf.AddTunnelBypasses("tunx"); err != nil {
				t.Fatal(err)
			}
		}
		if err := fw.SetIndependentLockdown(false); err != nil {
			t.Fatal(err)
		}
	}
	if err := fw.SetIndependentLockdown(true); err != nil {
		t.Fatal(err)
	}
	if d := duplicates(chainRules(t, lf)); len(d) > 0 {
		t.Errorf("rules stacked:\n%s", strings.Join(d, "\n"))
	}
}

// TestNSTakeover leaves the kill switch's tables behind, as the early boot unit or a daemon that
// exited with the kill switch on does, and has a new instance take them over: the result must be
// the same rules, once each, the forward chain's drop included.
func TestNSTakeover(t *testing.T) {
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := first.SetIndependentLockdown(true); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, r := range chainRules(t, first.(*LinuxFirewall)) {
		want[r] = true
	}
	// The first process is gone, and nothing of it runs on: here it shares this process, so its
	// bridge watch is stopped by hand
	lf := first.(*LinuxFirewall)
	lf.mu.Lock()
	lf.stopHairpinWatch()
	lf.mu.Unlock()

	second, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer second.Disable()
	if !second.HasLeftoverRules() {
		t.Fatal("the first instance's tables weren't seen as left over")
	}
	if err := second.SetIndependentLockdown(true); err != nil {
		t.Fatal(err)
	}
	rules := chainRules(t, second.(*LinuxFirewall))
	if d := duplicates(rules); len(d) > 0 {
		t.Errorf("rules stacked after takeover:\n%s", strings.Join(d, "\n"))
	}
	got := map[string]bool{}
	for _, r := range rules {
		got[r] = true
	}
	for r := range want {
		if !got[r] {
			t.Errorf("missing after takeover: %s", r)
		}
	}
	for r := range got {
		if !want[r] {
			t.Errorf("extra after takeover: %s", r)
		}
	}
}
