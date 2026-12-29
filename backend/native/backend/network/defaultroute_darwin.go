//go:build darwin

package network

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// PhysicalDefault is the underlay default route, ignoring leftover utun defaults.
type PhysicalDefault struct {
	Gateway string
	IfName  string
	IfIndex uint32
}

func LookupPhysicalDefault4() PhysicalDefault {
	return lookupPhysicalDefault("default", "inet")
}

func LookupPhysicalDefault6() PhysicalDefault {
	return lookupPhysicalDefault("-inet6", "inet6")
}

func lookupPhysicalDefault(getArg, netstatFamily string) PhysicalDefault {
	if d := fromRouteGet(getArg); d.IfName != "" {
		return d
	}
	return fromNetstat(netstatFamily, nwiRanking(netstatFamily))
}

// nwiRanking is configd's interface order from `scutil --nwi`. While a full tunnel
// holds the primary slot every physical default is scoped, and this order
// names the physical network macOS uses
func nwiRanking(family string) []string {
	out, err := exec.Command("/usr/sbin/scutil", "--nwi").CombinedOutput()
	if err != nil {
		return nil
	}
	return parseNWIRanking(string(out), family)
}

func parseNWIRanking(out, family string) []string {
	header := "IPv4 network interface information"
	if family == "inet6" {
		header = "IPv6 network interface information"
	}
	var ranked []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, header):
			in = true
		case !in:
		case strings.HasPrefix(trim, "REACH"), strings.HasSuffix(trim, "network interface information"):
			return ranked
		default:
			if name, rest, ok := strings.Cut(trim, ":"); ok && strings.HasPrefix(strings.TrimSpace(rest), "flags") {
				ranked = append(ranked, strings.TrimSpace(name))
			}
		}
	}
	return ranked
}

func fromRouteGet(getArg string) PhysicalDefault {
	args := []string{"-n", "get"}
	if getArg == "-inet6" {
		args = append(args, "-inet6", "default")
	} else {
		args = append(args, "default")
	}
	out, err := exec.Command("route", args...).CombinedOutput()
	if err != nil {
		return PhysicalDefault{}
	}
	var gw, ifName string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "gateway:"):
			gw = strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		case strings.HasPrefix(line, "interface:"):
			ifName = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	if ifName == "" || isTunnelIface(ifName) {
		return PhysicalDefault{}
	}
	return withIndex(gw, ifName)
}

// fromNetstat picks the physical default route, preferring the highest ranked
// interface when there are several. Without a ranking it takes netstat's first.
func fromNetstat(family string, ranking []string) PhysicalDefault {
	args := []string{"-rn"}
	if family != "" {
		args = append(args, "-f", family)
	}
	out, err := exec.Command("netstat", args...).CombinedOutput()
	if err != nil {
		return PhysicalDefault{}
	}
	gw, ifName := pickNetstatDefault(string(out), ranking)
	if ifName == "" {
		return PhysicalDefault{}
	}
	return withIndex(gw, ifName)
}

func pickNetstatDefault(out string, ranking []string) (gw, ifName string) {
	gateways := map[string]string{}
	var order []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "default" {
			continue
		}
		// Destination, Gateway, Flags, Netif, then an optional Expire or "!" column.
		g, netif := fields[1], fields[3]
		if isTunnelIface(netif) || strings.HasPrefix(g, "link#") {
			continue
		}
		if _, seen := gateways[netif]; !seen {
			gateways[netif] = g
			order = append(order, netif)
		}
	}
	for _, name := range ranking {
		if g, ok := gateways[name]; ok {
			return g, name
		}
	}
	if len(order) > 0 {
		return gateways[order[0]], order[0]
	}
	return "", ""
}

func withIndex(gw, ifName string) PhysicalDefault {
	d := PhysicalDefault{Gateway: gw, IfName: ifName}
	if iface, err := net.InterfaceByName(ifName); err == nil {
		d.IfIndex = uint32(iface.Index)
	}
	return d
}

// RouteInterface is the interface the routing table sends dst out of, so a connection kept out of
// the tunnel still reaches a network behind another interface (a second NIC, a VM bridge). 0 when
// that's a tunnel or there's no route: the caller uses the default one then. It asks the routing
// table directly (RTM_GET), as `route get` does, as it runs for every bypassed connection.
func RouteInterface(dst netip.Addr) uint32 {
	idx := routeGetIndex(dst.Unmap())
	if idx == 0 {
		return 0
	}
	iface, err := net.InterfaceByIndex(int(idx))
	if err != nil || isTunnelIface(iface.Name) {
		return 0
	}
	return idx
}

var routeSeq atomic.Int32

// routeGetIndex is the interface index of the route to dst, or 0.
func routeGetIndex(dst netip.Addr) uint32 {
	var a route.Addr
	switch {
	case dst.Is4():
		a = &route.Inet4Addr{IP: dst.As4()}
	case dst.Is6():
		a = &route.Inet6Addr{IP: dst.As16()}
	default:
		return 0
	}
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return 0
	}
	defer unix.Close(fd)
	// Only replies arrive, and every routing socket gets every message: a bound on the wait
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	pid, seq := uintptr(os.Getpid()), int(routeSeq.Add(1))
	req := route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    unix.RTM_GET,
		Flags:   unix.RTF_UP | unix.RTF_HOST,
		ID:      pid,
		Seq:     seq,
		Addrs:   []route.Addr{unix.RTAX_DST: a},
	}
	b, err := req.Marshal()
	if err != nil {
		return 0
	}
	// No route comes back as an error here (ESRCH)
	if _, err := unix.Write(fd, b); err != nil {
		return 0
	}
	buf := make([]byte, 2048)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			return 0
		}
		msgs, err := route.ParseRIB(route.RIBTypeRoute, buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			if rm, ok := m.(*route.RouteMessage); ok && rm.Type == unix.RTM_GET && rm.ID == pid && rm.Seq == seq {
				if rm.Err != nil {
					return 0
				}
				return uint32(rm.Index)
			}
		}
	}
}
