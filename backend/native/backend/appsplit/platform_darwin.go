package appsplit

import (
	"net"
	"net/netip"
	"path/filepath"
	"syscall"

	"github.com/wgtunnel/backend/bootstrap/bypass"
	"github.com/wgtunnel/backend/network"
	"github.com/wgtunnel/backend/splitengine"
	"github.com/wgtunnel/backend/vpn/firewall/mark"
	"golang.org/x/sys/unix"
)

func support() Support { return Support{Supported: true} }

func newOwnerLookup() (ownerLookup, error) {
	l, err := splitengine.NewOwnerLookup()
	if err != nil {
		return nil, err
	}
	return l, nil
}

// The process tree, swapped in tests
var (
	procParent      = splitengine.ParentPID
	procExe         = splitengine.ExePath
	procResponsible = responsiblePID
	// Store package identity is Windows only
	procPackageFamily = func(int) string { return "" }
)

// bypassDial sends bypassed connections outside the tunnel, marked for pf.
func bypassDial() splitengine.DialFunc {
	d := &net.Dialer{Control: func(_, address string, c syscall.RawConn) error {
		// The interface the routing table picks for the destination, when it isn't a tunnel: a
		// local network behind any interface. Else the default physical one.
		var idx uint32
		if dst, err := netip.ParseAddrPort(address); err == nil {
			idx = network.RouteInterface(dst.Addr())
		}
		bind := bypass.BindPhysical
		if idx != 0 {
			bind = func(fd uintptr) error { return bypass.BindInterface(fd, idx) }
		}
		var serr error
		if err := c.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, mark.DarwinAppBypassTOS)
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, mark.DarwinAppBypassTOS)
			if serr = bind(fd); serr == nil {
				// pf can't see the tos on IPv6, so it passes these by local port
				// Reuse: bypassed apps churn through TCP connections, which leave ports in
				// TIME_WAIT. A clash with a live connection is dialed again below.
				serr = bypass.BindPortRange6(fd, mark.DarwinAppBypassPorts6, true)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	return bypass.RetryAddrInUse(d.DialContext)
}

func compileApps(apps []App) procSet { return newPathSet(apps, false) }

// realPath is p with every link in it followed.
func realPath(p string) (string, error) { return filepath.EvalSymlinks(p) }

// kindSupported reports whether this OS can match apps of kind k: only executables here.
func kindSupported(k string) bool {
	return k == KindExecutable
}

// lookupOn is l: this OS matches sockets whatever interface they're bound to.
func lookupOn(l ownerLookup, _ string) ownerLookup { return l }

// watchSocketCloses has nothing to watch: this OS gives user space no notice of a socket
// closing, so a UDP verdict ends with its relay.
func watchSocketCloses(func(netip.AddrPort), func()) (func(), error) { return func() {}, nil }
