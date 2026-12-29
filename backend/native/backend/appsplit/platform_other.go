//go:build !linux && !darwin && !windows

package appsplit

import (
	"errors"
	"net/netip"

	"github.com/wgtunnel/backend/splitengine"
)

func support() Support { return Support{Reason: ReasonUnsupportedOS} }

func newOwnerLookup() (ownerLookup, error) {
	return nil, errors.New("app split: not supported on this OS yet")
}

var (
	procParent      = func(int) int { return 0 }
	procExe         = func(int) string { return "" }
	procResponsible = func(int) int { return 0 }
)

func bypassDial() splitengine.DialFunc { return nil }
func compileApps([]App) procSet        { return emptySet{} }

type emptySet struct{}

func (emptySet) resolve() procMatcher   { return emptySet{} }
func (emptySet) match(int, string) bool { return false }
func (emptySet) empty() bool            { return true }

// kindSupported reports whether this OS can match apps of kind k: only executables here.
func kindSupported(k string) bool {
	return k == KindExecutable
}

// lookupOn is l: this OS matches sockets whatever interface they're bound to.
func lookupOn(l ownerLookup, _ string) ownerLookup { return l }

// watchSocketCloses has nothing to watch: this OS gives user space no notice of a socket
// closing, so a UDP verdict ends with its relay.
func watchSocketCloses(func(netip.AddrPort), func()) (func(), error) { return func() {}, nil }
