// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build nstest && linux

package osfirewall

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"github.com/wgtunnel/backend/vpn/firewall"
	"golang.org/x/sys/unix"
)

// TestNSForward checks what the kill switch lets a container or VM forward, and what the host
// sends itself, in network namespaces. No root needed:
//
//	go test -c -tags nstest ./vpn/firewall/osfirewall -o /tmp/fw.test
//	unshare -Urnm /tmp/fw.test -test.run TestNS -test.v
//
// guest (10.9.0.2) forwards through this namespace, the host, to "lan" on i0, which answers on
// a public address (198.51.100.2) and a private one (192.168.50.2), and to "tun" on the
// interface standing in for the tunnel (203.0.113.2).
func TestNSForward(t *testing.T) {
	runtime.LockOSThread()
	host, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	newNS := func() netns.NsHandle {
		ns, err := netns.New()
		if err != nil {
			t.Fatal(err)
		}
		if err := netns.Set(host); err != nil {
			t.Fatal(err)
		}
		return ns
	}
	guest, lan, tun := newNS(), newNS(), newNS()

	h, _ := netlink.NewHandle()
	link := func(local, peer string, ns netns.NsHandle, localAddr, peerAddr []string, peerGW string) {
		if err := h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: local}, PeerName: peer}); err != nil {
			t.Fatal(err)
		}
		l, _ := h.LinkByName(local)
		p, _ := h.LinkByName(peer)
		for _, a := range localAddr {
			addr, _ := netlink.ParseAddr(a)
			_ = h.AddrAdd(l, addr)
		}
		_ = h.LinkSetUp(l)
		if err := h.LinkSetNsFd(p, int(ns)); err != nil {
			t.Fatal(err)
		}
		ph, _ := netlink.NewHandleAt(ns)
		pl, _ := ph.LinkByName(peer)
		for _, a := range peerAddr {
			addr, _ := netlink.ParseAddr(a)
			_ = ph.AddrAdd(pl, addr)
		}
		_ = ph.LinkSetUp(pl)
		lo, _ := ph.LinkByName("lo")
		_ = ph.LinkSetUp(lo)
		gw := net.ParseIP(peerGW)
		if err := ph.RouteAdd(&netlink.Route{Gw: gw}); err != nil {
			t.Fatal(err)
		}
	}
	link("g0", "g1", guest, []string{"10.9.0.1/24"}, []string{"10.9.0.2/24"}, "10.9.0.1")
	link("i0", "i1", lan, []string{"198.51.100.1/24", "192.168.50.1/24"}, []string{"198.51.100.2/24", "192.168.50.2/24"}, "198.51.100.1")
	link("tunx", "t1", tun, []string{"203.0.113.1/24"}, []string{"203.0.113.2/24"}, "203.0.113.1")
	// The tunnel's MTU is smaller than the guest's, as WireGuard's is
	if tx, err := h.LinkByName("tunx"); err == nil {
		_ = h.LinkSetMTU(tx, 1280)
	}
	lo, _ := h.LinkByName("lo")
	_ = h.LinkSetUp(lo)
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}

	serve := func(ns netns.NsHandle, addrs ...string) {
		ready := make(chan struct{})
		go func() {
			runtime.LockOSThread()
			_ = netns.Set(ns)
			for _, a := range addrs {
				ln, err := net.Listen("tcp", a+":8080")
				if err != nil {
					panic(err)
				}
				go func() {
					for {
						c, err := ln.Accept()
						if err != nil {
							return
						}
						_ = c.Close()
					}
				}()
			}
			close(ready)
			select {}
		}()
		<-ready
	}
	serve(lan, "198.51.100.2", "192.168.50.2")
	// A DHCP server stand-in on the LAN, and a control on another port: both echo
	echoUDP := func(ns netns.NsHandle, addr string) {
		ready := make(chan struct{})
		go func() {
			runtime.LockOSThread()
			_ = netns.Set(ns)
			c, err := net.ListenPacket("udp4", addr)
			if err != nil {
				panic(err)
			}
			close(ready)
			buf := make([]byte, 64)
			for {
				n, from, err := c.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = c.WriteTo(buf[:n], from)
			}
		}()
		<-ready
	}
	echoUDP(lan, "192.168.50.2:67")
	echoUDP(lan, "192.168.50.2:5353")
	// The host as the guests' DHCP server, as libvirt's dnsmasq is, and a control
	echoUDP(host, "10.9.0.1:67")
	echoUDP(host, "10.9.0.1:5354")
	// exchangeFrom is exchange from namespace ns.
	exchangeFrom := func(ns netns.NsHandle, lport int, to string) bool {
		res := make(chan bool)
		go func() {
			runtime.LockOSThread()
			_ = netns.Set(ns)
			c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: lport})
			if err != nil {
				res <- false
				return
			}
			defer c.Close()
			dst, _ := net.ResolveUDPAddr("udp4", to)
			_, _ = c.WriteTo([]byte("x"), dst)
			_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			_, _, err = c.ReadFrom(make([]byte, 8))
			res <- err == nil
		}()
		return <-res
	}
	// exchange sends from local port lport on the host and reports whether the answer came back.
	exchange := func(lport int, to string) bool {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: lport})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		dst, _ := net.ResolveUDPAddr("udp4", to)
		_, _ = c.WriteTo([]byte("x"), dst)
		_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		_, _, err = c.ReadFrom(make([]byte, 8))
		return err == nil
	}
	serve(tun, "203.0.113.2")

	dialFrom := func(ns netns.NsHandle, addr string) bool {
		res := make(chan bool)
		go func() {
			runtime.LockOSThread()
			_ = netns.Set(ns)
			c, err := net.DialTimeout("tcp", addr+":8080", 700*time.Millisecond)
			if err == nil {
				_ = c.Close()
			}
			res <- err == nil
		}()
		return <-res
	}

	// learnsMTU sends a packet too big for the tunnel, which may not be fragmented, and reports
	// whether the host's "fragmentation needed" answer reached the guest: its next send fails.
	learnsMTU := func(ns netns.NsHandle, addr string) bool {
		res := make(chan bool)
		go func() {
			runtime.LockOSThread()
			_ = netns.Set(ns)
			c, err := net.Dial("udp", addr+":9")
			if err != nil {
				res <- false
				return
			}
			defer c.Close()
			raw, _ := c.(*net.UDPConn).SyscallConn()
			_ = raw.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
			})
			big := make([]byte, 1400)
			_, _ = c.Write(big)
			time.Sleep(300 * time.Millisecond)
			_, err = c.Write(big)
			res <- errors.Is(err, unix.EMSGSIZE)
		}()
		return <-res
	}

	fw, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Disable()
	lf := fw.(*LinuxFirewall)
	private := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("10.0.0.0/8")}
	fullWithLanOut := firewall.Scope{
		Routes:     prefixes("0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/9", "192.128.0.0/11", "192.160.0.0/13", "192.169.0.0/16", "192.170.0.0/15", "192.172.0.0/14", "192.176.0.0/12", "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7", "196.0.0.0/6", "200.0.0.0/5", "208.0.0.0/4", "224.0.0.0/3"),
		Exceptions: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
	}

	type probe struct {
		from netns.NsHandle
		who  string
		addr string
		want bool
	}
	check := func(step string, probes ...probe) {
		t.Helper()
		for _, p := range probes {
			if got := dialFrom(p.from, p.addr); got != p.want {
				t.Errorf("%s: %s -> %s connected=%v, want %v", step, p.who, p.addr, got, p.want)
			}
		}
	}
	const pub, priv, tunAddr = "198.51.100.2", "192.168.50.2", "203.0.113.2"

	check("no firewall",
		probe{guest, "guest", pub, true}, probe{host, "host", pub, true})

	if err := h.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "brx"}}); err != nil {
		t.Fatal(err)
	}
	if err := fw.SetIndependentLockdown(true); err != nil {
		t.Fatal(err)
	}
	if lf.hairpin == nil || lf.hairpin[0] != "brx" {
		t.Errorf("bridge forwarding rules not set up: %v", lf.hairpin)
	}
	check("kill switch, no tunnel",
		probe{guest, "guest", pub, false}, probe{host, "host", pub, false},
		probe{guest, "guest", priv, false}, probe{host, "host", priv, false})
	if !exchange(68, "192.168.50.2:67") {
		t.Errorf("kill switch, no tunnel: DHCP to a server on the LAN didn't get through")
	}
	if exchange(5300, "192.168.50.2:5353") {
		t.Errorf("kill switch, no tunnel: UDP to the LAN outside DHCP got through")
	}
	if !exchangeFrom(guest, 68, "10.9.0.1:67") {
		t.Errorf("kill switch, no tunnel: a guest's DHCP to the host's server didn't get through")
	}
	if exchangeFrom(guest, 5301, "10.9.0.1:5354") {
		t.Errorf("kill switch, no tunnel: a guest's UDP to the host outside DHCP got through")
	}

	if err := fw.AllowLocalNetworks(private); err != nil {
		t.Fatal(err)
	}
	check("kill switch, LAN allowed",
		probe{guest, "guest", priv, true}, probe{host, "host", priv, true},
		probe{guest, "guest", pub, false}, probe{host, "host", pub, false})

	if err := lf.AddTunnelBypasses("tunx"); err != nil {
		t.Fatal(err)
	}
	check("kill switch, into the tunnel",
		probe{guest, "guest", tunAddr, true}, probe{host, "host", tunAddr, true},
		probe{guest, "guest", pub, false})

	// A full tunnel with 192.168.0.0/16 excluded: the LAN passes the kill switch only with sharing
	if err := fw.SetTunnelScope(fullWithLanOut); err != nil {
		t.Fatal(err)
	}
	if err := fw.SetTunnelRequirement(true, false); err != nil {
		t.Fatal(err)
	}
	// The guest's own network, 10.9.0.0/24, isn't excluded, so it stays off the LAN too
	check("kill switch, full tunnel excluding the LAN, LAN allowed",
		probe{guest, "guest", priv, false}, probe{host, "host", priv, true}, probe{guest, "guest", pub, false})
	if err := fw.RemoveLocalNetworks(); err != nil {
		t.Fatal(err)
	}
	check("kill switch, full tunnel excluding the LAN, LAN not allowed",
		probe{guest, "guest", priv, false}, probe{host, "host", priv, false}, probe{guest, "guest", tunAddr, true})
	if !learnsMTU(guest, tunAddr) {
		t.Errorf("kill switch, LAN not allowed: the guest never learned the tunnel's smaller MTU")
	}

	// Kill switch off, full tunnel still up: DisallowedIPs pass, nothing else outside the tunnel
	if err := fw.SetIndependentLockdown(false); err != nil {
		t.Fatal(err)
	}
	check("full tunnel excluding the LAN, kill switch off",
		probe{guest, "guest", priv, false}, probe{host, "host", priv, true},
		probe{guest, "guest", pub, false}, probe{host, "host", pub, false},
		probe{guest, "guest", tunAddr, true})

	if err := fw.SetTunnelScope(firewall.Scope{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}); err != nil {
		t.Fatal(err)
	}
	if err := fw.AllowLocalNetworks(private); err != nil {
		t.Fatal(err)
	}
	check("full tunnel, sharing is a kill switch setting only",
		probe{guest, "guest", priv, false}, probe{host, "host", priv, false})

	if err := fw.SetTunnelRequirement(false, false); err != nil {
		t.Fatal(err)
	}
	if err := fw.SetTunnelScope(firewall.Scope{}); err != nil {
		t.Fatal(err)
	}
	check("all off",
		probe{guest, "guest", pub, true}, probe{host, "host", pub, true})
	fmt.Println("done")
}

// TestNSHairpinEveryFamily checks that a family's table created after the bridge rules were set
// up, as IPv6 when the kill switch follows a tunnel that blocked only IPv4, gets them too.
func TestNSHairpinEveryFamily(t *testing.T) {
	h, _ := netlink.NewHandle()
	if err := h.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "brh"}}); err != nil {
		t.Fatal(err)
	}
	fw, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Disable()
	lf := fw.(*LinuxFirewall)
	has := func(table *nftable) bool {
		if table.Filter == nil {
			return false
		}
		fwd, err := getChainFromTable(lf.conn, table.Filter, chainNameForward)
		if err != nil {
			return false
		}
		r, _ := findRule(lf.conn, hairpinRule(table.Filter, fwd, "brh"))
		return r != nil
	}
	if err := fw.SetTunnelRequirement(true, false); err != nil {
		t.Fatal(err)
	}
	if !has(lf.nft4) {
		t.Fatal("IPv4 table has no rule for the bridge")
	}
	if err := fw.SetIndependentLockdown(true); err != nil {
		t.Fatal(err)
	}
	if !has(lf.nft4) || !has(lf.nft6) {
		t.Errorf("after the kill switch: IPv4 %t, IPv6 %t", has(lf.nft4), has(lf.nft6))
	}
}

func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// TestNSHairpinFollowsLinkEvents checks that a bridge made or removed while the kill switch is on
// gets its rule from the kernel's link event, well inside the 2 s the fallback poll would take,
// and that the watch stops once the firewall stops blocking.
func TestNSHairpinFollowsLinkEvents(t *testing.T) {
	h, _ := netlink.NewHandle()
	fw, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Disable()
	lf := fw.(*LinuxFirewall)
	if err := fw.SetIndependentLockdown(true); err != nil {
		t.Fatal(err)
	}
	has := func() bool {
		lf.mu.Lock()
		defer lf.mu.Unlock()
		fwd, err := getChainFromTable(lf.conn, lf.nft4.Filter, chainNameForward)
		if err != nil {
			return false
		}
		r, _ := findRule(lf.conn, hairpinRule(lf.nft4.Filter, fwd, "brev"))
		return r != nil
	}
	waitFor := func(what string, want bool) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for has() != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: no change within 1s", what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "brev"}}
	if err := h.LinkAdd(br); err != nil {
		t.Fatal(err)
	}
	waitFor("bridge added", true)
	if err := h.LinkDel(br); err != nil {
		t.Fatal(err)
	}
	waitFor("bridge removed", false)
	if err := fw.SetIndependentLockdown(false); err != nil {
		t.Fatal(err)
	}
	lf.mu.Lock()
	watching := lf.hairpinStop != nil
	lf.mu.Unlock()
	if watching {
		t.Error("the bridge watch still runs with the firewall not blocking")
	}
}
