//go:build vmtest && windows

package appsplit

import (
	"net"
	"os/exec"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tunName    = "wge2e"
	bundleApp  = `C:\e2e\App\app-1.0\e2e.exe`
	bundleRule = `C:\e2e\App`
)

// udpRefused is what a blocked UDP app sees. Winsock reports the engine's ICMP port unreachable as
// a reset, but Windows Defender Firewall's default rules drop inbound ICMPv4 port unreachable, as
// they do from any host, so with it on the app times out.
var udpRefused = func() string {
	out, _ := exec.Command("netsh", "advfirewall", "show", "allprofiles", "state").Output()
	if strings.Contains(string(out), "ON") {
		return "ERR timeout"
	}
	return "ERR reset"
}()

// native6Route gives iface an IPv6 default route through gw. Windows has no interface-scoped
// routes, and a host route for the target would take unbound sockets out of the tunnel too, but
// a default route doesn't: the tunnel's ::/1 and 8000::/1 are more specific. Bypassed sockets
// are pinned to the adapter, so they use it, and the bypass dialer needs it to find the adapter.
func native6Route(t *testing.T, iface, gw, _ string) (remove func()) {
	t.Helper()
	if out, err := exec.Command("netsh", "interface", "ipv6", "add", "route", "::/0", iface, gw, "metric=500", "store=active").CombinedOutput(); err != nil {
		t.Errorf("native IPv6 route: %v %s", err, out)
		return nil
	}
	return func() {
		_ = exec.Command("netsh", "interface", "ipv6", "delete", "route", "::/0", iface, gw, "store=active").Run()
	}
}

func init() {
	e2eListed = `C:\e2e\e2e-listed.exe`
	e2eOther = `C:\e2e\e2e-other.exe`
	prepareUDP = reportPortUnreachable
}

// reportPortUnreachable turns Winsock's port unreachable reporting back on. Go turns it off for
// every UDP socket (go.dev/issue/5834), so a Go app never sees the engine's reject; apps that use
// Winsock directly keep the default and do.
func reportPortUnreachable(c net.Conn) {
	rc, err := c.(*net.UDPConn).SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		flag, ret := uint32(1), uint32(0)
		_ = windows.WSAIoctl(windows.Handle(fd), windows.SIO_UDP_CONNRESET, (*byte)(unsafe.Pointer(&flag)),
			uint32(unsafe.Sizeof(flag)), nil, 0, &ret, nil, 0)
	})
}

func pingOnce(addr string) bool {
	out, err := exec.Command("ping", "-n", "1", "-w", "2000", addr).CombinedOutput()
	// Windows ping can exit 0 for "Destination host unreachable"; only a reply counts
	return err == nil && containsTTL(out)
}

func containsTTL(b []byte) bool {
	for i := 0; i+4 <= len(b); i++ {
		if string(b[i:i+4]) == "TTL=" {
			return true
		}
	}
	return false
}

// backstopPasses: WFP lets every socket of the daemon out, so the engine alone holds bypassed apps
// back while the kill switch is on.
func backstopPasses(*testing.T) (has, known bool) { return false, false }
