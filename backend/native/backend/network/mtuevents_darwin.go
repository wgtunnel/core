//go:build darwin

package network

import (
	"encoding/binary"
	"unsafe"

	"github.com/wgtunnel/backend/log"
	"golang.org/x/sys/unix"
)

// From sys/kern_event.h and net/net_kev.h.
const (
	sysprotoEvent   = 1
	siocSKevFilt    = 0x800c6502 // _IOW('e', 2, struct kev_request)
	kevVendorApple  = 1
	kevNetworkClass = 1
	kevDLSubclass   = 2
	kevDLSIFMTU     = 3
	kevMsgHeaderLen = 24 // kern_event_msg up to event_data
)

type kevRequest struct {
	vendorCode, kevClass, kevSubclass uint32
}

// openMTUEvents subscribes to the kernel's interface MTU change events, which route sockets don't
// report.
func openMTUEvents() (int, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_RAW, sysprotoEvent)
	if err != nil {
		return -1, err
	}
	req := kevRequest{kevVendorApple, kevNetworkClass, kevDLSubclass}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), siocSKevFilt, uintptr(unsafe.Pointer(&req))); errno != 0 {
		_ = unix.Close(fd)
		return -1, errno
	}
	return fd, nil
}

// watchMTUEvents calls onChange for each MTU change until fd is closed.
func watchMTUEvents(fd int, onChange func()) {
	buf := make([]byte, 1024)
	for {
		n, err := unix.Read(fd, buf)
		if err == unix.EINTR || err == unix.ENOBUFS {
			onChange()
			continue
		}
		if err != nil || n == 0 {
			return
		}
		for off := 0; off+kevMsgHeaderLen <= n; {
			size := int(binary.LittleEndian.Uint32(buf[off:]))
			if binary.LittleEndian.Uint32(buf[off+20:]) == kevDLSIFMTU {
				onChange()
			}
			if size < kevMsgHeaderLen {
				break
			}
			off += size
		}
	}
}

func (m *darwinMonitor) startMTUEvents() {
	fd, err := openMTUEvents()
	if err != nil {
		log.Error(tag, "MTU events: %v", err)
		return
	}
	m.mu.Lock()
	m.kevFd = fd
	m.mu.Unlock()
	go watchMTUEvents(fd, m.refresh)
}
