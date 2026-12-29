//go:build vmtest && linux

package appsplit

import (
	"go4.org/netipx"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/wgtunnel/backend/vpn/firewall/osfirewall/firewallmgr"
	"github.com/wgtunnel/backend/vpn/router"
	"github.com/wgtunnel/backend/vpn/router/osrouter"
)

// TestVMEndToEnd runs the engine as the daemon does: a full tunnel over real WireGuard to a peer
// in the "internet" netns from vm-inet.sh, with apps as separate processes. A server there says
// which address each connection came from: 10.66.0.2 is the tunnel, 10.99.0.1 the bypass.
// Root on the test VM: sudo GW=<gateway> KEEP=<ssh client> sh vm-inet.sh, go test -c -tags vmtest
// ./appsplit, then sudo ./appsplit.test -test.run 'TestVMEndToEnd$' -test.v

const (
	e2eTarget  = "203.0.113.10:7000"
	e2eUDP     = "203.0.113.10:7001"
	e2eTarget6 = "[2001:db8::5]:7000"
	e2eLAN     = "10.99.0.2:7000"
	e2eDNS     = "10.66.0.1:53"

	seenBypass = "SEEN 10.99.0.1"
)

func nftHasAppBypass(t *testing.T) bool {
	t.Helper()
	out, err := exec.Command("nft", "list", "ruleset").CombinedOutput()
	if err != nil {
		t.Fatalf("nft: %v %s", err, out)
	}
	return strings.Contains(string(out), "0x00400000")
}

func TestVMEndToEnd(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, bin := range []string{e2eListed, e2eOther} {
		if out, err := exec.Command("cp", self, bin).CombinedOutput(); err != nil {
			t.Fatalf("copy app: %v %s", err, out)
		}
	}
	if out, err := exec.Command("ip", "netns", "exec", "inet", "ip", "addr", "add", "2001:db8::5/128", "dev", "lo").CombinedOutput(); err != nil {
		t.Fatalf("v6 target: %v %s", err, out)
	}

	const iface = "wge2e0"
	dev, err := tun.CreateTUN(iface, 1420)
	if err != nil {
		t.Fatal(err)
	}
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
	setRoutes(t, rt, fullTunnel)
	if err := fw.AllowLocalNetworks([]netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	wrappedDev := Wrap(dev, []netip.Addr{netip.MustParseAddr("10.66.0.1")})
	defer apply(nil)
	stopWG := benchWireGuard(t, wrappedDev)
	defer stopWG()

	srv := exec.Command("ip", "netns", "exec", "inet", self, "-test.run", "^TestE2EServer$")
	srv.Env = append(os.Environ(), "E2E_SERVE=1")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()

	exclude := func() *Rules {
		return &Rules{Mode: ModeExclude, Apps: []App{{KindExecutable, e2eListed}}}
	}
	include := func() *Rules {
		return &Rules{Mode: ModeInclude, Apps: []App{{KindExecutable, e2eListed}}}
	}
	set := func(r *Rules) {
		t.Helper()
		if err := apply(r); err != nil {
			t.Fatal(err)
		}
	}
	type check = e2eCheck
	expect := func(step string, checks ...check) {
		t.Helper()
		e2eExpect(t, step, checks...)
	}

	// The tunnel itself works, and so does the WireGuard handshake through it
	waitTunnel := time.Now().Add(10 * time.Second)
	for runApp(t, e2eOther, "tcp "+e2eTarget) != seenTunnel {
		if time.Now().After(waitTunnel) {
			t.Fatal("tunnel never came up")
		}
		time.Sleep(500 * time.Millisecond)
	}
	expect("no rules",
		check{e2eListed, "tcp " + e2eTarget, seenTunnel},
		check{e2eListed, "tcp " + e2eTarget6, seenTunnel6},
	)

	set(exclude())
	expect("exclude",
		check{e2eListed, "tcp " + e2eTarget, seenBypass},
		check{e2eListed, "udp " + e2eUDP, seenBypass},
		check{e2eListed, "spawn " + e2eTarget, seenBypass},
		check{e2eOther, "tcp " + e2eTarget, seenTunnel},
		check{e2eOther, "udp " + e2eUDP, seenTunnel},
		// DNS to the tunnel's resolver follows the tunnel
		check{e2eListed, "udp " + e2eDNS, seenTunnel},
		// No native IPv6: the bypassed app is refused at once instead of tunneled
		check{e2eListed, "tcp " + e2eTarget6, refused},
		check{e2eOther, "tcp " + e2eTarget6, seenTunnel6},
	)
	if !nftHasAppBypass(t) {
		t.Error("exclude: full tunnel without the kill switch doesn't let the bypass mark out")
	}

	// With native IPv6, the bypassed app's IPv6 goes out natively
	if out, err := exec.Command("ip", "-6", "route", "replace", "default", "via", "fd99::2", "dev", "inet-up").CombinedOutput(); err != nil {
		t.Fatalf("v6 default route: %v %s", err, out)
	}
	expect("exclude, native IPv6",
		check{e2eListed, "tcp " + e2eTarget6, "SEEN fd99::1"},
		check{e2eOther, "tcp " + e2eTarget6, seenTunnel6},
	)
	if t.Failed() {
		for _, c := range [][]string{{"ip", "-6", "rule"}, {"ip", "-6", "route", "get", "2001:db8::5", "mark", "0x400000"}, {"ip", "-6", "addr"}, {"nft", "list", "table", "ip6", "wgtunnel"}, {"ip", "-6", "neigh", "show", "dev", "inet-up"}} {
			out, _ := exec.Command(c[0], c[1:]...).CombinedOutput()
			t.Logf("DIAG %v:\n%s", c, out)
		}
	}
	// The kill switch holds the bypassed app back on IPv6 too
	if err := fw.SetIndependentLockdown(true); err != nil {
		t.Fatal(err)
	}
	expect("exclude + kill switch, native IPv6",
		check{e2eListed, "tcp " + e2eTarget6, refused},
		check{e2eOther, "tcp " + e2eTarget6, seenTunnel6},
	)
	if err := fw.SetIndependentLockdown(false); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("ip", "-6", "route", "del", "default", "via", "fd99::2", "dev", "inet-up").Run()

	// A rule change cuts the bypassed connection
	h, first := startHold(t, e2eListed, e2eTarget)
	if first != seenBypass {
		t.Errorf("hold: first %q", first)
	}
	set(include())
	if got := h.again(t); strings.HasPrefix(got, "SEEN") {
		t.Errorf("bypassed connection survived the rule change: %q", got)
	} else {
		t.Logf("rule change cut the bypassed connection: %q", got)
	}

	expect("include",
		check{e2eListed, "tcp " + e2eTarget, seenTunnel},
		check{e2eListed, "spawn " + e2eTarget, seenTunnel},
		check{e2eOther, "tcp " + e2eTarget, seenBypass},
		check{e2eOther, "udp " + e2eUDP, seenBypass},
		check{e2eOther, "udp " + e2eDNS, seenTunnel},
	)
	// Not TCP or UDP: tunneled
	if !ping("10.66.0.1") {
		t.Error("include: ping into the tunnel failed")
	}

	// The kill switch holds bypassed apps to the local network, in the engine and the firewall
	set(exclude())
	streamLeakCheck(t, e2eListed, "203.0.113.10:7002", e2eTarget, strings.TrimPrefix(seenBypass, "SEEN "), net.Dial, fw.SetIndependentLockdown)
	h, first = startHold(t, e2eListed, e2eTarget)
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
	if nftHasAppBypass(t) {
		t.Error("kill switch on: the firewall still lets the bypass mark out")
	}
	// A full tunnel keeps the LAN inside, so the firewall wouldn't let a bypass to it out: the
	// engine refuses it at once rather than leave the app to time out
	expect("exclude + kill switch",
		check{e2eListed, "tcp " + e2eTarget, refused},
		check{e2eListed, "tcp " + e2eLAN, refused},
		check{e2eOther, "tcp " + e2eTarget, seenTunnel},
	)
	set(include())
	expect("include + kill switch",
		check{e2eOther, "tcp " + e2eTarget, refused},
		check{e2eOther, "udp " + e2eUDP, "ERR refused"},
		check{e2eOther, "tcp " + e2eLAN, refused},
		check{e2eListed, "tcp " + e2eTarget, seenTunnel},
	)
	// Exclude LAN: the config keeps the LAN outside the tunnel, and the kill switch lets the
	// allowed part through
	setRoutes(t, rt, lanExcluded)
	expect("include + kill switch, LAN excluded",
		check{e2eOther, "tcp " + e2eLAN, seenBypass},
		check{e2eListed, "tcp " + e2eTarget, seenTunnel},
	)
	setRoutes(t, rt, fullTunnel)
	if err := fw.RemoveLocalNetworks(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond) // the engine's kill switch watch
	expect("include + kill switch, no local sharing", check{e2eOther, "tcp " + e2eLAN, refused})
	if err := fw.SetIndependentLockdown(false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	expect("kill switch off again", check{e2eOther, "tcp " + e2eTarget, seenBypass})

	set(&Rules{Block: []App{{KindExecutable, e2eOther}}})
	expect("block",
		check{e2eOther, "tcp " + e2eTarget, refused},
		check{e2eOther, "udp " + e2eUDP, "ERR refused"},
		check{e2eListed, "tcp " + e2eTarget, seenTunnel},
	)

	set(nil)
	expect("cleared",
		check{e2eListed, "tcp " + e2eTarget, seenTunnel},
		check{e2eOther, "tcp " + e2eTarget, seenTunnel},
	)
}

var (
	fullTunnel  = &router.Config{Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}
	lanExcluded = func() *router.Config {
		lan := netip.MustParsePrefix("10.99.0.0/24")
		var b netipx.IPSetBuilder
		b.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
		b.RemovePrefix(lan)
		set, _ := b.IPSet()
		return &router.Config{
			Routes:     append(set.Prefixes(), netip.MustParsePrefix("::/0")),
			Exceptions: []netip.Prefix{lan},
		}
	}()
)

// setRoutes gives the tunnel the routes and exceptions of c.
func setRoutes(t *testing.T, rt router.Router, c *router.Config) {
	t.Helper()
	if err := rt.Set(&router.Config{
		TunnelAddrs: []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32"), netip.MustParsePrefix("fd00:66::2/128")},
		DNS:         []netip.Addr{netip.MustParseAddr("10.66.0.1")},
		Routes:      c.Routes,
		Exceptions:  c.Exceptions,
		MTU:         1420,
	}); err != nil {
		t.Fatal(err)
	}
}
