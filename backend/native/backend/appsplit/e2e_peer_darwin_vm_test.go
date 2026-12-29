//go:build vmtest && darwin

package appsplit

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/wgtunnel/backend/vpn/firewall/mark"
)

const (
	tunName    = "utun"
	bundleApp  = "/tmp/E2E.app/Contents/MacOS/e2e"
	bundleRule = "/tmp/E2E.app"
	udpRefused = refused
)

// native6Route routes host through gw for sockets bound to iface only.
func native6Route(t *testing.T, iface, gw, host string) (remove func()) {
	t.Helper()
	if out, err := exec.Command("route", "-n", "add", "-inet6", "-host", host, gw, "-ifscope", iface).CombinedOutput(); err != nil {
		t.Errorf("native IPv6 route: %v %s", err, out)
		return nil
	}
	return func() { _ = exec.Command("route", "-n", "delete", "-inet6", "-host", host, "-ifscope", iface).Run() }
}

func pingOnce(addr string) bool { return exec.Command("ping", "-c1", "-t2", addr).Run() == nil }

// backstopPasses reports whether pf passes the engine's bypass sockets.
func backstopPasses(t *testing.T) (has, known bool) {
	t.Helper()
	out, _ := exec.Command("pfctl", "-a", "wgtunnel", "-sr").CombinedOutput()
	r := mark.DarwinAppBypassPorts6
	// IPv6 relays pass by local port: pf can't see the tos there
	ports := fmt.Sprintf("port %d:%d", r.First, r.Last)
	tos, port := strings.Contains(string(out), "tos 0x30"), strings.Contains(string(out), ports)
	if tos != port {
		t.Errorf("pf passes bypass sockets by tos %v but by IPv6 port %v", tos, port)
	}
	return tos, true
}
