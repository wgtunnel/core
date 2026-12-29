// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build nstest && linux

package osrouter

import (
	"net"
	"net/netip"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"github.com/wgtunnel/backend/vpn/firewall/osfirewall"
	"github.com/wgtunnel/backend/vpn/router"
)

// TestNSRouting checks where the kernel sends traffic once the router has set up a tunnel, in a
// network namespace, no root needed:
//
//	go test -c -tags nstest ./vpn/router/osrouter -o /tmp/router.test
//	unshare -Urnm /tmp/router.test -test.run TestNS -test.v
//
// The network on i0 is 192.168.50.0/24 and 10.10.0.0/24, its gateway 192.168.50.254. A network
// can hand out a subnet inside the tunnel's AllowedIPs, or one equal to it, and must not pull
// that traffic out of the tunnel (TunnelCrack's LocalNet).
func TestNSRouting(t *testing.T) {
	runtime.LockOSThread()
	host, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := netns.Set(host); err != nil {
		t.Fatal(err)
	}
	h, _ := netlink.NewHandle()
	veth := func(name, peerName string, addrs ...string) netlink.Link {
		if err := h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: peerName}); err != nil {
			t.Fatal(err)
		}
		l, _ := h.LinkByName(name)
		p, _ := h.LinkByName(peerName)
		for _, a := range addrs {
			addr, _ := netlink.ParseAddr(a)
			if err := h.AddrAdd(l, addr); err != nil {
				t.Fatal(err)
			}
		}
		if err := h.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		if err := h.LinkSetNsFd(p, int(peer)); err != nil {
			t.Fatal(err)
		}
		return l
	}
	lan := veth("i0", "i1", "192.168.50.1/24", "10.10.0.1/24")
	veth("tunx", "t1")
	lo, _ := h.LinkByName("lo")
	_ = h.LinkSetUp(lo)
	if err := h.RouteAdd(&netlink.Route{LinkIndex: lan.Attrs().Index, Gw: net.ParseIP("192.168.50.254")}); err != nil {
		t.Fatal(err)
	}

	fw, err := osfirewall.New()
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Disable()
	r, err := New("tunx", fw, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	via := func(dst string) string {
		routes, err := netlink.RouteGet(net.ParseIP(dst))
		if err != nil || len(routes) == 0 {
			return "none"
		}
		l, err := netlink.LinkByIndex(routes[0].LinkIndex)
		if err != nil {
			return "?"
		}
		return l.Attrs().Name
	}
	expect := func(step string, want map[string]string) {
		t.Helper()
		for dst, iface := range want {
			if got := via(dst); got != iface {
				t.Errorf("%s: %s goes out %s, want %s", step, dst, got, iface)
			}
		}
	}
	p := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}

	expect("no tunnel", map[string]string{"192.168.50.10": "i0", "10.10.0.5": "i0", "8.8.8.8": "i0"})

	// Split tunnel: the LAN sits inside 192.168.0.0/16, and 10.10.0.0/24 is a tie
	if err := r.Set(&router.Config{
		TunnelAddrs:   p("10.64.0.2/32"),
		Routes:        p("192.168.0.0/16", "10.10.0.0/24"),
		PeerEndpoints: p("198.51.100.7/32"),
	}); err != nil {
		t.Fatal(err)
	}
	expect("split tunnel", map[string]string{
		"192.168.50.10":  "tunx", // more specific local route doesn't win
		"192.168.7.1":    "tunx",
		"10.10.0.5":      "tunx", // the tie goes to the config
		"8.8.8.8":        "i0",   // outside AllowedIPs
		"198.51.100.7":   "i0",   // the peer endpoint
		"192.168.50.254": "tunx", // the gateway itself is inside AllowedIPs too
	})

	// Full tunnel with the LAN excluded through DisallowedIPs
	if err := r.Set(&router.Config{
		TunnelAddrs:   p("10.64.0.2/32"),
		Routes:        subtract(p("0.0.0.0/0"), p("192.168.0.0/16", "198.51.100.7/32")),
		PeerEndpoints: p("198.51.100.7/32"),
		Exceptions:    p("192.168.0.0/16"),
	}); err != nil {
		t.Fatal(err)
	}
	expect("full tunnel excluding the LAN", map[string]string{
		"192.168.50.10": "i0",
		"10.10.0.5":     "tunx", // a full tunnel captures the rest of the local network
		"8.8.8.8":       "tunx",
		"198.51.100.7":  "i0",
	})

	if err := r.Set(&router.Config{}); err != nil {
		t.Fatal(err)
	}
	expect("tunnel down", map[string]string{"192.168.50.10": "i0", "10.10.0.5": "i0", "8.8.8.8": "i0"})
}

// subtract is AllowedIPs minus DisallowedIPs, as the backend hands the router a full tunnel's
// routes.
func subtract(from, minus []netip.Prefix) []netip.Prefix {
	out := from
	for _, m := range minus {
		var next []netip.Prefix
		for _, p := range out {
			next = append(next, cut(p, m)...)
		}
		out = next
	}
	return out
}

func cut(p, m netip.Prefix) []netip.Prefix {
	if !p.Overlaps(m) {
		return []netip.Prefix{p}
	}
	if m.Bits() <= p.Bits() {
		return nil
	}
	lo := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	hiAddr := p.Addr().AsSlice()
	bit := p.Bits()
	hiAddr[bit/8] |= 0x80 >> (bit % 8)
	a, _ := netip.AddrFromSlice(hiAddr)
	hi := netip.PrefixFrom(a, p.Bits()+1)
	return append(cut(lo, m), cut(hi, m)...)
}
