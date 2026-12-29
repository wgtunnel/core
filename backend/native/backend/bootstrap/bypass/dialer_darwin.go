//go:build darwin

package bypass

import (
	"net"

	"github.com/wgtunnel/backend/network"
	"github.com/wgtunnel/backend/vpn/firewall/mark"
	"golang.org/x/sys/unix"
)

// BypassSocket marks the socket with mark.DarwinBootstrapTOS via IP_TOS/IPV6_TCLASS, and binds an
// IPv6 socket in mark.DarwinBootstrapPorts6, which pf passes as it can't see the tos there.
func BypassSocket(fd uintptr) error {
	_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, mark.DarwinBootstrapTOS)
	_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, mark.DarwinBootstrapTOS)
	// No reuse: bootstrap traffic is light, so TIME_WAIT can't fill the range, and every
	// caller would need to retry a clash with a live connection
	return BindPortRange6(fd, mark.DarwinBootstrapPorts6, false)
}

func bindToDevice(fd uintptr, ifIndex uint32) error {
	if ifIndex == 0 {
		return nil
	}
	_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, int(ifIndex))
	_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, int(ifIndex))
	return nil
}

func Dialer(useBypass bool, ifIndex uint32) *net.Dialer {
	if !useBypass {
		return &net.Dialer{}
	}
	return NewBypassDialer(func(fd uintptr) error {
		if err := BypassSocket(fd); err != nil {
			return err
		}
		idx := ifIndex
		if idx == 0 {
			idx = defaultPhysicalIfIndex()
		}
		return bindToDevice(fd, idx)
	})
}

func NetworkDialer(ifIndex uint32) *net.Dialer {
	return NewBypassDialer(func(fd uintptr) error {
		if err := BypassSocket(fd); err != nil {
			return err
		}
		return bindToDevice(fd, ifIndex)
	})
}

// BindPhysical sends the socket out the default physical interface, around the tunnel's routes.
func BindPhysical(fd uintptr) error { return bindToDevice(fd, defaultPhysicalIfIndex()) }

// BindInterface sends the socket out interface ifIndex.
func BindInterface(fd uintptr, ifIndex uint32) error { return bindToDevice(fd, ifIndex) }

// defaultPhysicalIfIndex is the physical underlay as the network monitor tracks it: found again
// on each route change, not on each dial, which runs for every bypassed connection.
func defaultPhysicalIfIndex() uint32 {
	_ = network.StartMonitor()
	return network.GetMonitor().Current().IfIndex
}
