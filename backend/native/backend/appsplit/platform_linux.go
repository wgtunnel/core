package appsplit

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/wgtunnel/backend/splitengine"
	"github.com/wgtunnel/backend/vpn/firewall/mark"
)

func support() Support { return Support{Supported: true} }

func newOwnerLookup() (ownerLookup, error) {
	l, err := splitengine.NewOwnerLookup()
	if err != nil {
		return nil, err
	}
	return l, nil
}

// lookupOn asks about flows read from the TUN named tun, so sockets bound to it are found too.
func lookupOn(l ownerLookup, tun string) ownerLookup {
	ol, ok := l.(*splitengine.OwnerLookup)
	if !ok {
		return l
	}
	iface, err := net.InterfaceByName(tun)
	if err != nil {
		return l
	}
	return boundLookup{ol, uint32(iface.Index)}
}

type boundLookup struct {
	l       *splitengine.OwnerLookup
	ifindex uint32
}

func (b boundLookup) Lookup(f splitengine.Flow) (splitengine.Owner, error) {
	return b.l.LookupOn(f, b.ifindex)
}

// The process tree, swapped in tests
var (
	procParent = splitengine.ParentPID
	procExe    = splitengine.ExePath
	// Only macOS tells which app a process works for
	procResponsible = func(int) int { return 0 }
)

func bypassDial() splitengine.DialFunc {
	d := &net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark.LinuxAppBypassMarkNum)
		}); err != nil {
			return err
		}
		return serr
	}}
	return d.DialContext
}

// watchSocketCloses reports app UDP sockets the kernel destroys, see splitengine.WatchUDPCloses.
func watchSocketCloses(closed func(netip.AddrPort), lost func()) (func(), error) {
	return splitengine.WatchUDPCloses(closed, lost)
}

// linuxSet matches a process by its executable, the listed path or what that links to, or by the
// systemd app scope its desktop launcher, Flatpak or snapd started it in. A listed folder matches
// every program inside it, for an app installed in its own folder whose launcher starts another of
// its programs (Ladybird's /opt/ladybird/bin/ladybird runs as libexec/ladybird-hub).
type linuxSet struct {
	paths  []string
	scopes []App
}

func compileApps(apps []App) procSet {
	s := &linuxSet{}
	for _, a := range apps {
		if a.Kind == KindExecutable {
			s.paths = append(s.paths, a.Value)
		} else {
			s.scopes = append(s.scopes, a)
		}
	}
	return s
}

func (s *linuxSet) empty() bool { return len(s.paths) == 0 && len(s.scopes) == 0 }

func (s *linuxSet) resolve() procMatcher {
	m := &linuxMatcher{scopes: s.scopes}
	if len(s.paths) > 0 {
		m.exes, m.folders = resolvePaths(s.paths)
	}
	return m
}

// linuxMatcher is a linuxSet with its paths resolved for one decision. Folders end in a slash.
type linuxMatcher struct {
	exes    map[string]struct{}
	folders []string
	scopes  []App
}

func (m *linuxMatcher) match(pid int, exe string) bool {
	if exe != "" {
		if _, ok := m.exes[exe]; ok {
			return true
		}
		for _, f := range m.folders {
			if strings.HasPrefix(exe, f) {
				return true
			}
		}
	}
	if len(m.scopes) == 0 {
		return false
	}
	cg := readCgroup2Path("/proc/" + strconv.Itoa(pid))
	if cg == "" {
		return false
	}
	for _, name := range strings.Split(strings.Trim(cg, "/"), "/") {
		for _, a := range m.scopes {
			if scopeMatches(name, a) {
				return true
			}
		}
	}
	return false
}

// resolvePaths gives the listed files and folders, each also as what it links to now: the kernel
// reports a process's program with its links resolved. Folders end in a slash.
func resolvePaths(paths []string) (map[string]struct{}, []string) {
	exes := make(map[string]struct{}, len(paths)*2)
	var folders []string
	add := func(p string) {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			// The root folder would match every program
			if p = strings.TrimRight(p, "/"); p != "" {
				folders = append(folders, p+"/")
			}
			return
		}
		exes[p] = struct{}{}
	}
	for _, p := range paths {
		add(p)
		if real, err := filepath.EvalSymlinks(p); err == nil && real != p {
			add(real)
		}
	}
	return exes, folders
}

func readCgroup2Path(dir string) string {
	f, err := os.Open(dir + "/cgroup")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if p, ok := strings.CutPrefix(sc.Text(), "0::"); ok {
			return p
		}
	}
	return ""
}

// systemdEscape escapes an app id the way systemd unit names do. Desktop ids rarely need more
// than '-', the unit name separator.
func systemdEscape(id string) string {
	var b strings.Builder
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == ':':
			b.WriteByte(c)
		default:
			b.WriteString(`\x`)
			b.WriteString(strconv.FormatUint(uint64(c)|0x100, 16)[1:])
		}
	}
	return b.String()
}

// scopeMatches reports whether a cgroup directory name is the systemd unit of [a]'s app.
//
// Desktop launchers, Flatpak and snapd put each app in a unit named after it:
//
//	app[-<launcher>]-<app id>-<random>.scope   (XDG systemd integration; GNOME, flatpak)
//	app[-<launcher>]-<app id>@<random>.service (KDE)
//	snap.<snap name>.<app>-<uuid>.scope
func scopeMatches(name string, a App) bool {
	switch a.Kind {
	case KindSnap:
		return strings.HasPrefix(name, "snap."+a.Value+".")
	case KindFlatpak:
		return strings.HasPrefix(name, "app-flatpak-"+systemdEscape(a.Value)+"-")
	case KindDesktop:
		body, ok := strings.CutPrefix(name, "app-")
		if !ok {
			return false
		}
		if b, ok := strings.CutSuffix(body, ".scope"); ok {
			body = b
		} else if b, ok := strings.CutSuffix(body, ".service"); ok {
			body = b
		} else {
			return false
		}
		id := systemdEscape(strings.TrimSuffix(a.Value, ".desktop"))
		// The id is one '-'-separated segment (its own '-' are escaped), after an optional
		// launcher and before the random part
		for _, seg := range strings.FieldsFunc(body, func(r rune) bool { return r == '-' || r == '@' }) {
			if seg == id {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// kindSupported reports whether this OS can match apps of kind k: Linux knows desktop entries,
// Flatpak and Snap besides executables.
func kindSupported(k string) bool {
	return true
}
