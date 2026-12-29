// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build linux

package osfirewall

import (
	"fmt"
	"slices"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"github.com/wgtunnel/backend/log"
	"golang.org/x/sys/unix"
)

// hairpinRefresh paces the bridge check only when the kernel's link events can't be had
const hairpinRefresh = 2 * time.Second

// addRulesOnce inserts the rules that aren't in place yet.
func (f *LinuxFirewall) addRulesOnce(rules []*nftables.Rule) error {
	for _, rule := range rules {
		existing, err := findRule(f.conn, rule)
		if err != nil {
			return fmt.Errorf("find rule: %w", err)
		}
		if existing == nil {
			f.conn.InsertRule(rule)
		}
	}
	return nil
}

// dhcpRules keep DHCP working while the kill switch blocks: DHCPv4 on an IPv4 table, DHCPv6 on
// an IPv6 one, client to server and back, both ways. The host as a client keeps its lease
// renewing: leaving that to the local network setting would drop renewals to a server on a
// private address, and the link with them. The host as a server (libvirt's or LXD's dnsmasq on
// their bridge) still hands its guests their addresses. Nothing else gets through: sending from
// the server port takes root.
func dhcpRules(table *nftable, chain *nftables.Chain) []*nftables.Rule {
	client, server := uint16(68), uint16(67)
	if table.Proto == nftables.TableFamilyIPv6 {
		client, server = 546, 547
	}
	return []*nftables.Rule{
		udpPortsRule(table.Filter, chain, client, server),
		udpPortsRule(table.Filter, chain, server, client),
	}
}

// icmpErrorRule lets the host send the ICMP errors conntrack ties to a flow the firewall already
// let through. The one that matters is "fragmentation needed" (IPv6: "packet too big"): a
// container or VM sends with a larger MTU than the tunnel's, and without that answer from the
// host its connections stall on the first full-size packet. Only a related error passes, so
// it goes back to the flow's own source, carrying nothing but the start of the packet it answers.
func icmpErrorRule(table *nftable, chain *nftables.Chain) *nftables.Rule {
	proto := byte(unix.IPPROTO_ICMP)
	if table.Proto == nftables.TableFamilyIPv6 {
		proto = unix.IPPROTO_ICMPV6
	}
	return &nftables.Rule{
		Table: table.Filter,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
			&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           []byte{0x04, 0x00, 0x00, 0x00}, // RELATED, as the other ct state rules
				Xor:            []byte{0, 0, 0, 0},
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

func udpPortsRule(table *nftables.Table, chain *nftables.Chain, sport, dport uint16) *nftables.Rule {
	ports := []byte{byte(sport >> 8), byte(sport), byte(dport >> 8), byte(dport)}
	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 4},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ports},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

// tunnelForwardRules accept forwarded traffic into the tunnel and out of it.
func tunnelForwardRules(table *nftables.Table, chain *nftables.Chain, iface string) []*nftables.Rule {
	return []*nftables.Rule{
		ifaceRule(table, chain, expr.MetaKeyOIFNAME, iface),
		ifaceRule(table, chain, expr.MetaKeyIIFNAME, iface),
	}
}

func ifaceRule(table *nftables.Table, chain *nftables.Chain, key expr.MetaKey, iface string) *nftables.Rule {
	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: key, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte(iface + "\x00")},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

// hairpinRule accepts forwarding that comes in and goes out on the same bridge, like two
// containers on one Docker network. It never leaves the bridge, so it can't leave past the kill
// switch, whatever the bridge is called or is attached to.
func hairpinRule(table *nftables.Table, chain *nftables.Chain, bridge string) *nftables.Rule {
	name := []byte(bridge + "\x00")
	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: name},
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: name},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

func listBridges() []string {
	links, err := netlink.LinkList()
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range links {
		if name := l.Attrs().Name; l.Type() == "bridge" && len(name) < unix.IFNAMSIZ {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// syncHairpin brings the same-bridge accept rules in line with the bridges there are now.
// Caller holds f.mu.
func (f *LinuxFirewall) syncHairpin() {
	want := listBridges()
	if slices.Equal(want, f.hairpin) {
		return
	}
	for _, table := range f.getTables() {
		if table.Filter == nil {
			continue
		}
		fwd, err := getChainFromTable(f.conn, table.Filter, chainNameForward)
		if err != nil {
			continue
		}
		for _, b := range f.hairpin {
			if !slices.Contains(want, b) {
				f.deleteMatchingRule(hairpinRule(table.Filter, fwd, b))
			}
		}
		for _, b := range want {
			rule := hairpinRule(table.Filter, fwd, b)
			if existing, _ := findRule(f.conn, rule); existing == nil {
				f.conn.InsertRule(rule)
			}
		}
	}
	if err := f.conn.Flush(); err != nil {
		log.Error(tag, "flush bridge forwarding rules: %v", err)
		return
	}
	f.hairpin = want
}

// startHairpinWatch follows bridges that come and go, as Docker networks do, while the firewall
// blocks: the kernel's link events say when, and the rules are synced then. The subscription is in
// place before it returns, so a bridge made after the caller's sync is still seen. Caller holds
// f.mu.
func (f *LinuxFirewall) startHairpinWatch() {
	if f.hairpinStop != nil {
		return
	}
	stop := make(chan struct{})
	f.hairpinStop = stop
	updates := make(chan netlink.LinkUpdate, 64)
	if err := netlink.LinkSubscribe(updates, stop); err != nil {
		log.Error(tag, "link events: %v (checking bridges every %v)", err, hairpinRefresh)
		go f.hairpinPoll(stop)
		return
	}
	go f.hairpinEvents(stop, updates)
}

// stopHairpinWatch ends the watch once the firewall stops blocking. Caller holds f.mu.
func (f *LinuxFirewall) stopHairpinWatch() {
	if f.hairpinStop != nil {
		close(f.hairpinStop)
		f.hairpinStop = nil
	}
}

func (f *LinuxFirewall) hairpinEvents(stop chan struct{}, updates chan netlink.LinkUpdate) {
	for {
		select {
		case <-stop:
			return
		case u, ok := <-updates:
			if !ok {
				// The subscription failed, an overrun included: subscribe again and sync, as
				// events may have been lost
				select {
				case <-stop:
					return
				default:
				}
				updates = make(chan netlink.LinkUpdate, 64)
				if err := netlink.LinkSubscribe(updates, stop); err != nil {
					log.Error(tag, "link events: %v (checking bridges every %v)", err, hairpinRefresh)
					f.hairpinPoll(stop)
					return
				}
				f.syncHairpinIfWatching(stop)
				continue
			}
			if u.Link == nil {
				continue
			}
			// A removal doesn't say the link was a bridge: it's known by name instead
			if u.Link.Type() == "bridge" || u.Header.Type == unix.RTM_DELLINK && f.hasHairpin(u.Link.Attrs().Name) {
				f.syncHairpinIfWatching(stop)
			}
		}
	}
}

// hairpinPoll is the fallback when link events can't be had.
func (f *LinuxFirewall) hairpinPoll(stop chan struct{}) {
	t := time.NewTicker(hairpinRefresh)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			f.syncHairpinIfWatching(stop)
		}
	}
}

func (f *LinuxFirewall) hasHairpin(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.hairpin, name)
}

func (f *LinuxFirewall) syncHairpinIfWatching(stop chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hairpinStop == stop && f.IsEnabled() {
		f.syncHairpin()
	}
}
