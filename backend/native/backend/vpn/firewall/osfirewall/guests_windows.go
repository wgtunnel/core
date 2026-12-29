// Copyright (c) 2026 Zane Schepke / WG Tunnel

package osfirewall

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/wgtunnel/backend/instance"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/vpn/firewall"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// WSL2 and other Hyper-V guests send through the virtual switch without entering the host's
// network stack, so no WFP filter of ours sees their packets and they get out while the host is
// blocked. Windows 11's Hyper-V firewall filters them on the switch, per VM creator (WSL is one).
// While the host blocks, each creator's default outbound action is Block and one allow rule lets
// out firewall.GuestOutside. The settings persist, so a crash leaves guests blocked like the
// host, and Disable or the next run restores the creator's own default.
//
// They're changed through WMI (hvwmi_windows.go), the interface the cmdlets use; the firewall
// service doesn't pick up registry writes. Machines without a VM creator never open WMI.

const (
	hvPolicyKey   = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	hvCreatorsKey = hvPolicyKey + `\HyperVVMCreators`
	hvRulesKey    = hvPolicyKey + `\HyperVRules`
)

type guestFilter struct {
	active  bool
	applied []netip.Prefix
	// creators seen when the rules went in, so the ones removed later are cleaned up too
	creators []string
	// failed is set when applying stopped with an error, maybe part way with guests already
	// blocked: release still runs, and the next sync applies again
	failed bool
}

// guestRulePrefix starts every Hyper-V rule name of this instance.
func guestRulePrefix() string {
	return "wgtunnel-guest-" + instance.Name() + "-"
}

// hvCreators lists the registered VM creators, such as WSL. Nil when Hyper-V firewall isn't
// available.
func hvCreators() []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, hvCreatorsKey, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil
	}
	var out []string
	for _, n := range names {
		g, err := windows.GUIDFromString(n)
		if err != nil {
			continue
		}
		out = append(out, strings.ToUpper(g.String()))
	}
	slices.Sort(out)
	return out
}

// hasGuestLeftover reports guest rules an earlier run of this instance left enforced.
func hasGuestLeftover() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, hvRulesKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return false
	}
	state := strings.ToLower(guestRulePrefix() + "state-")
	return slices.ContainsFunc(names, func(n string) bool {
		return strings.HasPrefix(strings.ToLower(n), state)
	})
}

// syncGuests brings the Hyper-V firewall in line with the host's blocking. Caller holds f.mu.
func (f *WindowsFirewall) syncGuests() {
	on := f.IsEnabled()
	if !on {
		f.releaseGuests()
		return
	}
	creators := hvCreators()
	if len(creators) == 0 {
		return
	}
	allow := guestOutside(f)
	if f.guests.active && !f.guests.failed && slices.Equal(allow, f.guests.applied) && slices.Equal(creators, f.guests.creators) {
		return
	}
	start := time.Now()
	if err := applyGuests(creators, hvAddresses(allow)); err != nil {
		log.Error(tag, "Hyper-V guest firewall: %v", err)
		f.retryGuestsLater()
		// Guests may already be blocked: kept as active, so the kill switch going off releases
		// them, with every creator seen so far
		for _, c := range f.guests.creators {
			if !slices.Contains(creators, c) {
				creators = append(creators, c)
			}
		}
		f.guests = guestFilter{active: true, creators: creators, failed: true}
		return
	}
	f.guests = guestFilter{active: true, applied: allow, creators: creators}
	log.Debug(tag, "Blocked Hyper-V guests outside %d prefixes (%d creators, %s)", len(allow), len(creators), time.Since(start).Round(time.Millisecond))
}

// releaseGuests removes this instance's guest rules and restores each creator's default, unless
// another instance still blocks it. Caller holds f.mu.
func (f *WindowsFirewall) releaseGuests() {
	if !f.guests.active && !f.guestLeftover {
		return
	}
	creators := hvCreators()
	for _, c := range f.guests.creators {
		if !slices.Contains(creators, c) {
			creators = append(creators, c)
		}
	}
	if len(creators) > 0 {
		if err := releaseGuests(creators); err != nil {
			log.Error(tag, "Hyper-V guest firewall release: %v", err)
			// Guests stay blocked until it goes through: try again even if nothing else changes
			f.retryGuestsLater()
			return
		}
		log.Debug(tag, "Released Hyper-V guests")
	}
	f.guests = guestFilter{}
	f.guestLeftover = false
}

// guestRetry spaces out attempts after a failed guest change, such as one that found an earlier
// WMI call still running.
const guestRetry = 15 * time.Second

// retryGuestsLater syncs the guests again after guestRetry, once however often it's asked.
// Caller holds f.mu.
func (f *WindowsFirewall) retryGuestsLater() {
	if f.guestRetrying {
		return
	}
	f.guestRetrying = true
	time.AfterFunc(guestRetry, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.guestRetrying = false
		f.syncGuests()
	})
}

func guestOutside(f *WindowsFirewall) []netip.Prefix {
	return firewall.GuestOutside(f.scope, f.allowedNets(), f.blockedV4.Load(), f.blockedV6.Load())
}

// hvAddresses spells prefixes the way the Hyper-V rule store takes them. It rejects ::/0 and
// ::1, and takes 0.0.0.0/0 but never matches it, so both defaults go in as their two halves and
// ::1, which never leaves a guest, is dropped.
func hvAddresses(prefixes []netip.Prefix) []string {
	var out []string
	for _, p := range prefixes {
		switch p.String() {
		case "0.0.0.0/0":
			out = append(out, "0.0.0.0/1", "128.0.0.0/1")
		case "::/0":
			out = append(out, "::/1", "8000::/1")
		case "::1/128":
		default:
			out = append(out, p.String())
		}
	}
	return out
}
