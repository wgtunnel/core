package appsplit

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"github.com/wgtunnel/backend/bootstrap/bypass"
	"github.com/wgtunnel/backend/network"
	"github.com/wgtunnel/backend/splitengine"
	"golang.org/x/sys/windows"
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
	procParent = splitengine.ParentPID
	procExe    = splitengine.ExePath
	// Only macOS tells which app a process works for
	procResponsible   = func(int) int { return 0 }
	procPackageFamily = packageFamilyOf
)

var procGetPackageFamilyName = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetPackageFamilyName")

// packageFamilyOf is the Store package family a process runs as, or "" for a process with no
// package identity.
func packageFamilyOf(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	// PACKAGE_FAMILY_NAME_MAX_LENGTH is 64 + 1 + 13, plus the terminator
	var buf [128]uint16
	n := uint32(len(buf))
	r, _, _ := procGetPackageFamilyName.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&n)),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	// APPMODEL_ERROR_NO_PACKAGE for an unpackaged process
	if r != 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:])
}

var errNoPhysicalRoute = errors.New("app split: no route outside the tunnel for this address family")

// bypassDial sends bypassed connections out the adapter Windows routes them to when that isn't
// a tunnel (a local network behind any adapter), else out the physical adapter with the default
// route. WFP lets the daemon's sockets out; the engine holds bypassed apps back itself while the
// kill switch is on. A family the adapter has no default route for is refused rather than left to
// the routing table, which would put it in the tunnel.
func bypassDial() splitengine.DialFunc {
	d := &net.Dialer{Control: func(nw, address string, c syscall.RawConn) error {
		v6 := strings.HasSuffix(nw, "6")
		family := uint16(windows.AF_INET)
		if v6 {
			family = windows.AF_INET6
		}
		var idx uint32
		if dst, err := netip.ParseAddrPort(address); err == nil {
			idx = network.RouteInterface(dst.Addr())
		}
		if idx == 0 {
			idx = bypass.PhysicalIfIndex(family)
		}
		if idx == 0 {
			return errNoPhysicalRoute
		}
		var serr error
		if err := c.Control(func(fd uintptr) {
			if v6 {
				serr = bypass.BindFamilies(fd, 0, idx)
			} else {
				serr = bypass.BindFamilies(fd, idx, 0)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	return d.DialContext
}

// Windows paths ignore case.
func compileApps(apps []App) procSet { return newPathSet(apps, true) }

// realPath is p with every symlink and junction in it followed, as Windows itself resolves it:
// one open, where filepath.EvalSymlinks opens every folder on the way and can't follow junctions.
func realPath(p string) (string, error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	// No access asked for, only the name; backup semantics lets a folder be opened too
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_PATH)
	for {
		// 0 is FILE_NAME_NORMALIZED | VOLUME_NAME_DOS: a C:\ path, not a device name
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		// Too small: n is the size needed, terminator included
		if int(n) >= len(buf) {
			buf = make([]uint16, n)
			continue
		}
		final := windows.UTF16ToString(buf[:n])
		if rest, ok := strings.CutPrefix(final, `\\?\UNC\`); ok {
			return `\\` + rest, nil
		}
		return strings.TrimPrefix(final, `\\?\`), nil
	}
}

// kindSupported reports whether this OS can match apps of kind k: only executables here.
func kindSupported(k string) bool {
	return k == KindExecutable
}

// lookupOn is l: this OS matches sockets whatever interface they're bound to.
func lookupOn(l ownerLookup, _ string) ownerLookup { return l }

// watchSocketCloses has nothing to watch: this OS gives user space no notice of a socket
// closing, so a UDP verdict ends with its relay.
func watchSocketCloses(func(netip.AddrPort), func()) (func(), error) { return func() {}, nil }
