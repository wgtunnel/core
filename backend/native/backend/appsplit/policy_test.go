package appsplit

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/wgtunnel/backend/splitengine"
)

// fakeTree is a process tree: pid → parent and executable.
type fakeTree map[int]struct {
	parent      int
	exe         string
	responsible int // the app a macOS helper works for, 0 for none
}

func (t fakeTree) install(tb testing.TB) {
	oldParent, oldExe, oldResp := procParent, procExe, procResponsible
	procParent = func(pid int) int { return t[pid].parent }
	procExe = func(pid int) string { return t[pid].exe }
	procResponsible = func(pid int) int { return t[pid].responsible }
	tb.Cleanup(func() { procParent, procExe, procResponsible = oldParent, oldExe, oldResp })
}

type fakeLookup map[splitengine.Flow]splitengine.Owner

func (l fakeLookup) Lookup(f splitengine.Flow) (splitengine.Owner, error) {
	o, ok := l[f]
	if !ok {
		return splitengine.Owner{}, errors.New("not found")
	}
	return o, nil
}

type exeSet map[string]bool

func (s exeSet) resolve() procMatcher         { return s }
func (s exeSet) match(_ int, exe string) bool { return s[exe] }
func (s exeSet) empty() bool                  { return len(s) == 0 }

func flowTo(dst string, sport uint16) splitengine.Flow {
	return splitengine.Flow{Proto: 6, Src: netip.AddrPortFrom(netip.MustParseAddr("10.66.0.2"), sport), Dst: netip.MustParseAddrPort(dst)}
}

func TestPolicyVerdicts(t *testing.T) {
	tree := fakeTree{
		100: {1, "/usr/bin/browser", 0},
		101: {100, "/usr/lib/browser/helper", 0}, // a child of a listed app
		200: {1, "/usr/bin/editor", 0},
		300: {1, "/usr/bin/telemetry", 0},
		301: {300, "/usr/bin/sh", 0},
		400: {1, "/usr/sbin/resolved", 0},
		500: {1, "/usr/bin/daemon", 0},
		// macOS helpers the system started for an app: launchd's children, the app responsible
		102: {1, "/usr/libexec/browser.SearchHelper", 100},
		202: {1, "/usr/libexec/editor.Indexer", 200},
		302: {1, "/usr/libexec/telemetry.Uploader", 300},
	}
	tree.install(t)
	var (
		browser   = flowTo("1.1.1.1:443", 1000)
		helper    = flowTo("1.1.1.1:443", 1001)
		editor    = flowTo("1.1.1.1:443", 2000)
		telemetry = flowTo("1.1.1.1:443", 3000)
		telChild  = flowTo("1.1.1.1:443", 3001)
		dns       = flowTo("10.64.0.1:53", 4000)
		self      = flowTo("1.1.1.1:443", 5000)
		gone      = flowTo("1.1.1.1:443", 6000)
		lanFlow   = flowTo("192.168.1.10:445", 1002)
		search    = flowTo("1.1.1.1:443", 1003)
		indexer   = flowTo("1.1.1.1:443", 2001)
		uploader  = flowTo("1.1.1.1:443", 3002)
	)
	lookup := fakeLookup{
		browser:   {PID: 100, Exe: "/usr/bin/browser"},
		helper:    {PID: 101, Exe: "/usr/lib/browser/helper"},
		lanFlow:   {PID: 100, Exe: "/usr/bin/browser"},
		editor:    {PID: 200, Exe: "/usr/bin/editor"},
		telemetry: {PID: 300, Exe: "/usr/bin/telemetry"},
		telChild:  {PID: 301, Exe: "/usr/bin/sh"},
		dns:       {PID: 400, Exe: "/usr/sbin/resolved"},
		self:      {PID: 500, Exe: "/usr/bin/daemon"},
		search:    {PID: 102, Exe: "/usr/libexec/browser.SearchHelper"},
		indexer:   {PID: 202, Exe: "/usr/libexec/editor.Indexer"},
		uploader:  {PID: 302, Exe: "/usr/libexec/telemetry.Uploader"},
	}
	ksOn := false
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	newPolicy := func(mode Mode) *policy {
		return &policy{
			mode:   mode,
			split:  exeSet{"/usr/bin/browser": true},
			block:  exeSet{"/usr/bin/telemetry": true},
			lookup: lookup,
			dns:    []netip.Addr{netip.MustParseAddr("10.64.0.1")},
			self:   500,
			killSwitch: func() (bool, []netip.Prefix) {
				if !ksOn {
					return false, nil
				}
				return true, lan
			},
		}
	}
	const (
		T = splitengine.Tunnel
		B = splitengine.Bypass
		X = splitengine.Block
	)
	cases := []struct {
		name string
		mode Mode
		ks   bool
		flow splitengine.Flow
		want splitengine.Verdict
	}{
		{"exclude: listed bypasses", ModeExclude, false, browser, B},
		{"exclude: listed app's child bypasses", ModeExclude, false, helper, B},
		{"exclude: unlisted tunnels", ModeExclude, false, editor, T},
		{"exclude: blocked app", ModeExclude, false, telemetry, X},
		{"exclude: blocked app's child", ModeExclude, false, telChild, X},
		{"exclude: unknown owner tunnels", ModeExclude, false, gone, T},
		{"exclude + kill switch: bypass blocked", ModeExclude, true, browser, X},
		{"exclude + kill switch: bypass to LAN allowed", ModeExclude, true, lanFlow, B},
		{"exclude + kill switch: unlisted still tunnels", ModeExclude, true, editor, T},

		{"include: listed tunnels", ModeInclude, false, browser, T},
		{"include: listed app's child tunnels", ModeInclude, false, helper, T},
		{"include: unlisted bypasses", ModeInclude, false, editor, B},
		{"include: blocked app", ModeInclude, false, telemetry, X},
		{"include: unknown owner tunnels, never bypasses", ModeInclude, false, gone, T},
		{"include + kill switch: unlisted blocked", ModeInclude, true, editor, X},
		{"include + kill switch: listed tunnels", ModeInclude, true, browser, T},

		{"DNS to the tunnel's resolver follows the tunnel", ModeInclude, false, dns, T},
		{"DNS follows the tunnel with the kill switch on", ModeInclude, true, dns, T},
		{"the daemon's own traffic tunnels", ModeInclude, false, self, T},
		{"include + kill switch: the daemon's own traffic tunnels", ModeInclude, true, self, T},

		{"exclude: helper working for a listed app bypasses", ModeExclude, false, search, B},
		{"exclude: helper working for an unlisted app tunnels", ModeExclude, false, indexer, T},
		{"include: helper working for a listed app tunnels", ModeInclude, false, search, T},
		{"include: helper working for an unlisted app bypasses", ModeInclude, false, indexer, B},
		{"include + kill switch: helper working for a listed app tunnels", ModeInclude, true, search, T},
		{"helper working for a blocked app is blocked", ModeInclude, false, uploader, X},

		{"no split: blocked app", ModeNone, false, telemetry, X},
		{"no split: others tunnel", ModeNone, false, browser, T},
	}
	for _, c := range cases {
		ksOn = c.ks
		if got := newPolicy(c.mode).Decide(c.flow); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}

	if v := newPolicy(ModeExclude).Unknown(); v != T {
		t.Errorf("Unknown: %v", v)
	}
	p := newPolicy(ModeInclude)
	p.lookup = nil
	if v := p.Decide(editor); v != T {
		t.Errorf("no owner lookup: %v, want tunnel", v)
	}
}
