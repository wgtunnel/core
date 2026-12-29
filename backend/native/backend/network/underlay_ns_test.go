// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build nstest && linux

package network

import (
	"context"
	"net"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestNSUnderlayWhileResuming recreates a laptop waking up with a full tunnel up and Docker
// running, in a network namespace, no root needed:
//
//	go test -c -tags nstest ./network -o /tmp/network.test
//	unshare -Urnm /tmp/network.test -test.run TestNS -test.v
//
// The tunnel's default lives in its own table and the physical NIC has no address or default
// route yet, while a Docker bridge is up with an address. The bridge leads nowhere, so it must
// never be taken for the network.
func TestNSUnderlayWhileResuming(t *testing.T) {
	runtime.LockOSThread()
	ctx := context.Background()
	h, _ := netlink.NewHandle()
	up := func(l netlink.Link, addrs ...string) netlink.Link {
		if err := h.LinkAdd(l); err != nil {
			t.Fatal(err)
		}
		got, _ := h.LinkByName(l.Attrs().Name)
		for _, a := range addrs {
			addr, _ := netlink.ParseAddr(a)
			if err := h.AddrAdd(got, addr); err != nil {
				t.Fatal(err)
			}
		}
		if err := h.LinkSetUp(got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	lo, _ := h.LinkByName("lo")
	_ = h.LinkSetUp(lo)

	tun := up(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wgtund9"}}, "172.16.0.2/32")
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	if err := h.RouteAdd(&netlink.Route{LinkIndex: tun.Attrs().Index, Dst: def, Table: 52, Scope: unix.RT_SCOPE_LINK}); err != nil {
		t.Fatal(err)
	}
	rule := netlink.NewRule()
	rule.Table, rule.Priority = 52, 200
	if err := h.RuleAdd(rule); err != nil {
		t.Fatal(err)
	}
	up(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-0123456789ab"}}, "172.18.0.1/16")
	eth := up(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "enp9s0"}, PeerName: "enp9s0p"})

	pick := func(prev NetworkInfo) NetworkInfo {
		info, err := underlayFromDefaultRoute(ctx, nil)
		if err == errPhysicalDefaultHidden {
			info, err = bestPhysicalUnderlay(ctx, nil, prev)
		}
		if err != nil {
			return NetworkInfo{Type: NetworkDisconnected}
		}
		return info
	}

	if got := pick(NetworkInfo{}); got.Type != NetworkDisconnected {
		t.Errorf("waking up, no physical address yet: picked %s (type %d), want disconnected", got.InterfaceName, got.Type)
	}

	// The NIC gets its address and default route back
	addr, _ := netlink.ParseAddr("192.168.50.10/24")
	if err := h.AddrAdd(eth, addr); err != nil {
		t.Fatal(err)
	}
	if err := h.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Gw: net.ParseIP("192.168.50.1")}); err != nil {
		t.Fatal(err)
	}
	if got := pick(NetworkInfo{}); got.InterfaceName != "enp9s0" {
		t.Errorf("network back: picked %q, want enp9s0", got.InterfaceName)
	}
}
