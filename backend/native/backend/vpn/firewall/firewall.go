package firewall

import (
	"net/netip"
	"sync"
)

// Firewall is responsible for managing the system's firewall rules, especially the kill switch. It operates independently of the router.
type Firewall interface {

	// SetPersist sets whether the kill switch should persist tunnel down
	SetPersist(enabled bool)

	// SetTunnelRequirement declares which address families the currently active tunnel's
	// own config requires full-tunnel kill-switch protection for.
	SetTunnelRequirement(v4, v6 bool) error

	// SetIndependentLockdown turns the manual/persistent kill switch on (blocking both
	// families) or off. Turning it off releases a family only if the active tunnel's own
	// SetTunnelRequirement doesn't also require it.
	SetIndependentLockdown(enabled bool) error

	// IsEnabled reports whether the kill switch is currently active (any family blocked,
	// for any reason).
	IsEnabled() bool

	// IsPersistent whether the kill switch was enabled to persist tunnel changes
	IsPersistent() bool

	// Disable is a hard reset. It deactivates the kill switch unconditionally and cleans up
	// all rules and internal requirement state, ignoring any active tunnel's requirement.
	// It also removes rules an earlier process left in place.
	Disable() error

	// HasLeftoverRules reports kill switch rules an earlier process left enforced, read
	// from the OS when this firewall was created. The OS drops them on reboot.
	HasLeftoverRules() bool

	// Release leaves the current rules enforced after this process exits, for the next
	// daemon to take over without a gap. Enabling the kill switch takes leftover rules
	// over. Disable removes them. With acrossReboot, Windows also keeps them through a
	// reboot, enforced before the service starts. Elsewhere the OS drops them on reboot
	// and an early boot step puts them back.
	Release(acrossReboot bool) error
	// SetAcrossReboot sets whether the kill switch's rules are kept through a reboot while it is
	// on, so a crash or power loss can't drop them either. Only Windows can keep rules through a
	// reboot. Elsewhere it does nothing, and an early boot step puts the rules back.
	SetAcrossReboot(enabled bool) error

	// AllowLocalNetworks sets the local network prefixes the kill switch lets through. They are
	// kept as a setting, so they can be set while it is off. With a tunnel up they pass only where
	// its config keeps them outside the tunnel, see Outside.
	AllowLocalNetworks([]netip.Prefix) error

	// RemoveLocalNetworks clears the setting and removes its rules
	RemoveLocalNetworks() error

	// IsAllowLocalNetworksEnabled reports whether local networks are set
	IsAllowLocalNetworksEnabled() bool

	// LocalNetworks returns a copy of the local network prefixes set by AllowLocalNetworks
	LocalNetworks() []netip.Prefix

	// KillSwitchNetworks returns the destinations the kill switch lets out of the physical NIC:
	// the local networks set by AllowLocalNetworks, where the active tunnel's config keeps them
	// outside the tunnel. Per-app split tunneling holds bypassed apps to these, so the engine and
	// the firewall agree.
	KillSwitchNetworks() []netip.Prefix

	// SetTunnelScope sets what the active tunnel's config routes. A blocking firewall lets out
	// only what Outside allows for it: never a range the config tunnels, and with the kill switch
	// on only the local networks the user allowed. It belongs to the tunnel and is cleared with
	// it. The zero Scope removes it.
	SetTunnelScope(Scope) error
}

var (
	changeMu  sync.Mutex
	onChanges []func()
)

// OnChange registers fn to run after the kill switch, or the local networks it lets through,
// change: per-app split tunneling decides its flows again at once.
func OnChange(fn func()) {
	changeMu.Lock()
	onChanges = append(onChanges, fn)
	changeMu.Unlock()
}

// NotifyChange runs the OnChange functions. The OS firewalls call it after such a change, outside
// their own locks, so the functions may ask them about their state.
func NotifyChange() {
	changeMu.Lock()
	fns := append([]func(){}, onChanges...)
	changeMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}
