// Package ipstack reports what the OS network stack supports.
package ipstack

import "net"

// IPv6 reports whether the kernel has an IPv6 stack.
// It isn't cached, so a transient failure doesn't stick.
func IPv6() bool {
	conn, err := net.ListenPacket("udp6", "[::]:0")
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
