//go:build !android

package bind

import "syscall"

// RelayControl is Android only for now
func RelayControl(_ bool) func(network, address string, c syscall.RawConn) error { return nil }
