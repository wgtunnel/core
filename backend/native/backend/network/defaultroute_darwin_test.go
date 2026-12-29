package network

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// RouteInterface gives the interface `route get` names, for local, LAN, internet and IPv6
// destinations.
func TestRouteInterfaceMatchesRouteGet(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "1.1.1.1", "192.168.64.5", "10.255.255.1", "::1", "2606:4700:4700::1111"} {
		dst := netip.MustParseAddr(s)
		args := []string{"-n", "get"}
		if dst.Is6() {
			args = append(args, "-inet6")
		}
		out, _ := exec.Command("route", append(args, s)...).CombinedOutput()
		want := ""
		for _, line := range strings.Split(string(out), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "interface:"); ok {
				want = strings.TrimSpace(v)
			}
		}
		got := ""
		if idx := routeGetIndex(dst); idx != 0 {
			if iface, err := net.InterfaceByIndex(int(idx)); err == nil {
				got = iface.Name
			}
		}
		if got != want {
			t.Errorf("%s: got %q, route get says %q", s, got, want)
		}
	}
}

// A network behind a second adapter (Ethernet to a lab next to Wi-Fi, a Thunderbolt bridge) is
// found on that adapter, so an excluded app reaches it. A feth pair stands in for it: the kernel
// adds the subnet route when the address is assigned, as for any adapter. Root only.
func TestRouteInterfaceSecondAdapter(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create an interface")
	}
	run := func(args ...string) {
		if out, err := exec.Command("ifconfig", args...).CombinedOutput(); err != nil {
			t.Fatalf("ifconfig %v: %v %s", args, err, out)
		}
	}
	run("feth78", "create")
	t.Cleanup(func() { _ = exec.Command("ifconfig", "feth78", "destroy").Run() })
	run("feth79", "create")
	t.Cleanup(func() { _ = exec.Command("ifconfig", "feth79", "destroy").Run() })
	run("feth78", "peer", "feth79")
	run("feth79", "up")
	run("feth78", "inet", "10.78.0.1/24", "up")
	run("feth78", "inet6", "fd78::1/64")
	iface, err := net.InterfaceByName("feth78")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"10.78.0.5", "fd78::5"} {
		if got := RouteInterface(netip.MustParseAddr(s)); got != uint32(iface.Index) {
			t.Errorf("%s: interface %d, want feth78 (%d)", s, got, iface.Index)
		}
	}
}
