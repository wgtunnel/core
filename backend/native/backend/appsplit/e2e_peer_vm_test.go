//go:build vmtest && (darwin || windows)

package appsplit

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/wgtunnel/backend/bind"
	"github.com/wgtunnel/backend/bootstrap/bypass"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/vpn/firewall/osfirewall/firewallmgr"
	"github.com/wgtunnel/backend/vpn/router"
	"github.com/wgtunnel/backend/vpn/router/osrouter"
	"golang.org/x/crypto/curve25519"
)

// TestPeerEndToEnd runs the engine on macOS or Windows as the daemon does: a full tunnel over
// real WireGuard, with the OS kill switch. The WireGuard peer is another process on this machine
// with its own user-space stack, which answers at E2E_TARGET from inside the tunnel. A server on
// another host answers at the same address outside it. So the address each answer reports says
// where the connection went: 10.66.0.2 is the tunnel, anything else the bypass.
//
// Root (admin) on the VM, with E2E_TARGET the other host's address (not on this machine's LAN) and
// E2E_KEEP the SSH client's, which stays out of the tunnel.

// TestE2EPeer is the WireGuard peer: E2E_PEER is "<private hex> <client public hex> <target>".
func TestE2EPeer(t *testing.T) {
	args := strings.Fields(os.Getenv("E2E_PEER"))
	if len(args) != 3 {
		t.Skip("peer for TestPeerEndToEnd")
	}
	target := netip.MustParseAddr(args[2])
	addrs := []netip.Addr{
		netip.MustParseAddr("10.66.0.1"), netip.MustParseAddr("fd00:66::1"),
		target, netip.MustParseAddr("2001:db8::5"),
	}
	tdev, tnet, err := netstack.CreateNetTUN(addrs, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "peer: "), func(device.StatusCode) {})
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=51820\npublic_key=%s\nallowed_ip=10.66.0.2/32\nallowed_ip=fd00:66::2/128\n", args[0], args[1])); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	for _, ap := range []netip.AddrPort{netip.AddrPortFrom(target, 7000), netip.MustParseAddrPort("[2001:db8::5]:7000")} {
		ln, err := tnet.ListenTCPAddrPort(ap)
		if err != nil {
			t.Fatal(err)
		}
		go serveWho(ln)
	}
	for _, ap := range []netip.AddrPort{netip.AddrPortFrom(target, 7001), netip.MustParseAddrPort("10.66.0.1:53")} {
		pc, err := tnet.ListenUDPAddrPort(ap)
		if err != nil {
			t.Fatal(err)
		}
		go serveWhoUDP(pc)
	}
	fmt.Println("PEER READY")
	select {}
}

func wgKey(t *testing.T) (priv, pub []byte) {
	t.Helper()
	priv = make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		t.Fatal(err)
	}
	priv[0] &= 248
	priv[31] = priv[31]&127 | 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func TestPeerEndToEnd(t *testing.T) {
	target, keep := os.Getenv("E2E_TARGET"), os.Getenv("E2E_KEEP")
	if target == "" || keep == "" {
		t.Skip("E2E_TARGET and E2E_KEEP")
	}
	tcpTarget, udpTarget := target+":7000", target+":7001"
	const tcpTarget6, dns = "[2001:db8::5]:7000", "10.66.0.1:53"

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(bundleApp), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bin := range []string{e2eListed, e2eOther, bundleApp} {
		if err := copyFile(self, bin); err != nil {
			t.Fatalf("copy app: %v", err)
		}
	}

	// Without the tunnel: what the other host sees of a bypassed connection
	direct := runApp(t, e2eOther, "tcp "+tcpTarget)
	if !strings.HasPrefix(direct, "SEEN ") || direct == seenTunnel {
		t.Fatalf("server at %s unreachable without the tunnel: %q", tcpTarget, direct)
	}
	seenBypass := direct
	t.Logf("bypassed connections arrive as %q", seenBypass)

	cPriv, cPub := wgKey(t)
	sPriv, sPub := wgKey(t)
	peer := exec.Command(self, "-test.run", "^TestE2EPeer$")
	peer.Env = append(os.Environ(), fmt.Sprintf("E2E_PEER=%s %s %s", hex.EncodeToString(sPriv), hex.EncodeToString(cPub), target))
	peer.Stderr = os.Stderr
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Process.Kill(); _ = peer.Wait() }()

	dev, err := tun.CreateTUN(tunName, 1420)
	if err != nil {
		t.Fatal(err)
	}
	iface, _ := dev.Name()
	fw, err := firewallmgr.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fw.Disable() }()
	rt, err := osrouter.New(iface, fw, dev)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if err := rt.Set(&router.Config{
		TunnelAddrs: []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32"), netip.MustParsePrefix("fd00:66::2/128")},
		Routes:      []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		MTU:         1420,
		Exceptions:  []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr(keep), 32)},
	}); err != nil {
		t.Fatal(err)
	}
	wrappedDev := Wrap(dev, []netip.Addr{netip.MustParseAddr("10.66.0.1")})
	defer apply(nil)
	wg := device.NewDevice(wrappedDev, bind.NewBind(false), log.WithTag("e2e").DeviceLogger(), func(device.StatusCode) {})
	useRelease(wrappedDev, wg)
	defer wg.Close()
	if err := wg.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:51820\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
		hex.EncodeToString(cPriv), hex.EncodeToString(sPub))); err != nil {
		t.Fatal(err)
	}
	if err := wg.Up(); err != nil {
		t.Fatal(err)
	}

	set := func(r *Rules) {
		t.Helper()
		if err := apply(r); err != nil {
			t.Fatal(err)
		}
	}
	exclude := func(apps ...App) *Rules { return &Rules{Mode: ModeExclude, Apps: apps} }
	include := func(apps ...App) *Rules { return &Rules{Mode: ModeInclude, Apps: apps} }
	listed := App{KindExecutable, e2eListed}
	bundle := App{KindExecutable, bundleRule}
	type check = e2eCheck

	deadline := time.Now().Add(15 * time.Second)
	for runApp(t, e2eOther, "tcp "+tcpTarget) != seenTunnel {
		if time.Now().After(deadline) {
			t.Fatal("tunnel never came up")
		}
		time.Sleep(500 * time.Millisecond)
	}
	e2eExpect(t, "no rules",
		check{e2eListed, "tcp " + tcpTarget, seenTunnel},
		check{e2eListed, "tcp " + tcpTarget6, seenTunnel6},
	)

	set(exclude(listed, bundle))
	e2eExpect(t, "exclude",
		check{e2eListed, "tcp " + tcpTarget, seenBypass},
		check{e2eListed, "udp " + udpTarget, seenBypass},
		check{e2eListed, "spawn " + tcpTarget, seenBypass},
		check{bundleApp, "tcp " + tcpTarget, seenBypass},
		check{e2eOther, "tcp " + tcpTarget, seenTunnel},
		check{e2eOther, "udp " + udpTarget, seenTunnel},
		check{e2eListed, "udp " + dns, seenTunnel},
		check{e2eListed, "tcp " + tcpTarget6, refused},
		check{e2eOther, "tcp " + tcpTarget6, seenTunnel6},
	)
	// Native IPv6, when E2E_NATIVE6 is "<interface> <gateway> <this host's address>": a route
	// through the interface (see native6Route) gives the bypass a way out, while unbound sockets
	// keep the tunnel.
	if f := strings.Fields(os.Getenv("E2E_NATIVE6")); len(f) == 3 {
		if remove := native6Route(t, f[0], f[1], "2001:db8::5"); remove != nil {
			native := "SEEN " + f[2]
			e2eExpect(t, "exclude, native IPv6",
				check{e2eListed, "tcp " + tcpTarget6, native},
				check{e2eOther, "tcp " + tcpTarget6, seenTunnel6},
			)
			// The daemon's own bootstrap sockets (DNS upstreams, endpoint lookups) get out too,
			// with or without the kill switch
			bootstrap := func(step string) {
				t.Helper()
				got := "ERR dial"
				if c, err := bypass.Dialer(true, 0).Dial("tcp", tcpTarget6); err == nil {
					got = who(c)
					_ = c.Close()
				}
				if got != native {
					t.Errorf("%s: bootstrap socket %q, want %q", step, got, native)
				} else {
					t.Logf("%s: bootstrap socket = %q", step, got)
				}
			}
			bootstrap("native IPv6")
			// The kill switch holds the bypassed app back on IPv6 too
			if err := fw.SetIndependentLockdown(true); err != nil {
				t.Fatal(err)
			}
			e2eExpect(t, "exclude + kill switch, native IPv6",
				check{e2eListed, "tcp " + tcpTarget6, refused},
				check{e2eOther, "tcp " + tcpTarget6, seenTunnel6},
			)
			bootstrap("kill switch, native IPv6")
			if err := fw.SetIndependentLockdown(false); err != nil {
				t.Fatal(err)
			}
			remove()
		}
	}
	if has, ok := backstopPasses(t); ok && !has {
		t.Error("exclude: full tunnel without the kill switch doesn't pass the bypass mark")
	}

	h, first := startHold(t, e2eListed, tcpTarget)
	if first != seenBypass {
		t.Errorf("hold: first %q", first)
	}
	set(include(listed))
	if got := h.again(t); strings.HasPrefix(got, "SEEN") {
		t.Errorf("bypassed connection survived the rule change: %q", got)
	} else {
		t.Logf("rule change cut the bypassed connection: %q", got)
	}
	e2eExpect(t, "include",
		check{e2eListed, "tcp " + tcpTarget, seenTunnel},
		check{e2eListed, "spawn " + tcpTarget, seenTunnel},
		check{e2eOther, "tcp " + tcpTarget, seenBypass},
		check{e2eOther, "udp " + udpTarget, seenBypass},
		check{e2eOther, "udp " + dns, seenTunnel},
	)
	ping := func() bool { return pingOnce("10.66.0.1") }
	if !ping() {
		t.Error("include: ping into the tunnel failed")
	}

	set(exclude(listed))
	streamLeakCheck(t, e2eListed, target+":7002", tcpTarget, strings.TrimPrefix(seenBypass, "SEEN "), bypass.Dialer(true, 0).Dial, fw.SetIndependentLockdown)
	h, first = startHold(t, e2eListed, tcpTarget)
	if first != seenBypass {
		t.Errorf("kill switch hold: first %q", first)
	}
	if err := fw.SetIndependentLockdown(true); err != nil {
		t.Fatal(err)
	}
	if got := h.again(t); strings.HasPrefix(got, "SEEN") {
		t.Errorf("bypassed connection survived the kill switch: %q", got)
	} else {
		t.Logf("kill switch cut the bypassed connection: %q", got)
	}
	if has, ok := backstopPasses(t); ok && has {
		t.Error("kill switch on: the firewall still passes the bypass mark")
	}
	e2eExpect(t, "exclude + kill switch",
		check{e2eListed, "tcp " + tcpTarget, refused},
		check{e2eOther, "tcp " + tcpTarget, seenTunnel},
	)
	// Local network sharing covers only what the config keeps outside the tunnel. The target,
	// standing in for a LAN host, is routed into this full tunnel, so a bypass to it is refused
	// at once, as the firewall wouldn't let it out. Reaching an excluded LAN: TestVMEndToEnd.
	if err := fw.AllowLocalNetworks([]netip.Prefix{netip.MustParsePrefix(target + "/32")}); err != nil {
		t.Fatal(err)
	}
	e2eExpect(t, "exclude + kill switch + local sharing, LAN in the tunnel",
		check{e2eListed, "tcp " + tcpTarget, refused},
		check{e2eOther, "tcp " + tcpTarget, seenTunnel},
	)
	if err := fw.RemoveLocalNetworks(); err != nil {
		t.Fatal(err)
	}
	set(include(listed))
	e2eExpect(t, "include + kill switch",
		check{e2eOther, "tcp " + tcpTarget, refused},
		check{e2eListed, "tcp " + tcpTarget, seenTunnel},
	)
	// The kill switch going off takes effect before the call returns, through its change notice
	if err := fw.SetIndependentLockdown(false); err != nil {
		t.Fatal(err)
	}
	e2eExpect(t, "kill switch off again", check{e2eOther, "tcp " + tcpTarget, seenBypass})

	set(&Rules{Block: []App{{KindExecutable, e2eOther}}})
	e2eExpect(t, "block",
		check{e2eOther, "tcp " + tcpTarget, refused},
		check{e2eOther, "udp " + udpTarget, udpRefused},
		check{e2eListed, "tcp " + tcpTarget, seenTunnel},
	)

	set(nil)
	e2eExpect(t, "cleared",
		check{e2eListed, "tcp " + tcpTarget, seenTunnel},
		check{e2eOther, "tcp " + tcpTarget, seenTunnel},
	)
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o755)
}
