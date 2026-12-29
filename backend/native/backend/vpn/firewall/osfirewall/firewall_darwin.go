// Copyright (c) 2026 Zane Schepke / WG Tunnel
//
// Portions of this file are derived from Tailscale
// Copyright (c) Tailscale Inc & contributors
// Licensed under the BSD 3-Clause License
// See NOTICE and LICENSES/BSD-3-Clause.txt in the project root

//go:build darwin

package osfirewall

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wgtunnel/backend/instance"
	"github.com/wgtunnel/backend/ipstack"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/vpn/firewall"
	"github.com/wgtunnel/backend/vpn/firewall/mark"
)

const (
	tag = "Firewall"
)

// Named after the instance in New, so a beta install's rules never touch release's. Release
// keeps the names it always had.
var (
	// Top-level anchor call inserted into the live main ruleset. A sub-anchor
	// under com.apple/* is only evaluated when that wildcard is already loaded.
	pfAnchorName = instance.Default
	// Previous name, flushed so an upgrade does not leave it under Apple's wildcard.
	pfLegacyAnchorName = "com.apple/" + instance.Default
	// pf enable references a released firewall still holds. /var/run is cleared on boot,
	// as are pf rules and references.
	pfTokenFile = "/var/run/" + instance.Default + "-pf-tokens"
)

func useInstanceNames() {
	n := instance.Name()
	pfAnchorName = n
	pfLegacyAnchorName = "com.apple/" + n
	pfTokenFile = "/var/run/" + n + "-pf-tokens"
}

type DarwinFirewall struct {
	mu sync.Mutex

	tunName   string
	localNets []netip.Prefix
	// what the active tunnel routes, see firewall.Outside
	scope    firewall.Scope
	peerPass []netip.Prefix
	// ksNets is KillSwitchNetworks, kept current under mu and read without it: the split engines
	// ask on every decision, and mu is held through pfctl reloads
	ksNets atomic.Pointer[[]netip.Prefix]
	// listen ports of local proxy tunnels, which have no router to permit their peers
	proxyPorts map[int32]uint16
	// proxy listeners on a network address, open to the local network
	proxyInbound map[int32][]firewall.InboundPort

	v6Available bool

	tunnelReqV4       atomic.Bool
	tunnelReqV6       atomic.Bool
	persistKillSwitch atomic.Bool

	blockedV4 atomic.Bool
	blockedV6 atomic.Bool

	pfToken string

	// anchor rules an earlier process left, until taken over or removed
	leftover bool

	// virtual NICs passed so a NAT guest can be forwarded into the tun
	vmIfaces []string
	// non-nil while the anchor is loaded and the list is being refreshed.
	vmStop chan struct{}
}

func New() (firewall.Firewall, error) {
	useInstanceNames()
	return &DarwinFirewall{v6Available: ipstack.IPv6(), leftover: anchorHasRules()}, nil
}

func (f *DarwinFirewall) HasLeftoverRules() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.leftover
}

// SetAcrossReboot has nothing to do, macOS drops pf rules on reboot and the daemon puts them back
// when it starts.
func (f *DarwinFirewall) SetAcrossReboot(bool) error { return nil }

// Release keeps the anchor and pf enabled. ensurePF already saved the reference, so
// whichever process later takes the rules over or removes them drops it.
func (f *DarwinFirewall) Release(bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopVMWatchLocked()
	f.pfToken = ""
	return nil
}

func anchorHasRules() bool {
	out, err := exec.Command("pfctl", "-a", pfAnchorName, "-sr").CombinedOutput()
	return err == nil && strings.Contains(string(out), "block")
}

func appendPFToken(token string) error {
	fh, err := os.OpenFile(pfTokenFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer fh.Close()
	_, err = fmt.Fprintln(fh, token)
	return err
}

// releaseSavedPFTokens drops every saved reference except keep, the one this process holds.
// Earlier processes left the others, whether they released or crashed.
func releaseSavedPFTokens(keep string) {
	data, err := os.ReadFile(pfTokenFile)
	if err != nil {
		return
	}
	for _, token := range strings.Fields(string(data)) {
		if token != keep {
			_, _ = exec.Command("pfctl", "-X", token).CombinedOutput()
		}
	}
	_ = os.Remove(pfTokenFile)
	if keep != "" {
		if err := appendPFToken(keep); err != nil {
			log.Error(tag, "save pf token: %v", err)
		}
	}
}

func (f *DarwinFirewall) SetPersist(enabled bool) {
	// The split engines follow the flag through change notices alone
	if f.persistKillSwitch.Swap(enabled) != enabled {
		firewall.NotifyChange()
	}
}

func (f *DarwinFirewall) IsPersistent() bool { return f.persistKillSwitch.Load() }
func (f *DarwinFirewall) IsEnabled() bool    { return f.blockedV4.Load() || f.blockedV6.Load() }

func (f *DarwinFirewall) SetTunnelRequirement(v4, v6 bool) error {
	// Routers set it on every change, mostly to what it was
	changed := f.tunnelReqV4.Load() != v4 || f.tunnelReqV6.Load() != v6
	err := f.setTunnelRequirement(v4, v6)
	if changed {
		// The kill switch's pass set follows the requirement too, see SetTunnelScope
		firewall.NotifyChange()
	}
	return err
}

func (f *DarwinFirewall) setTunnelRequirement(v4, v6 bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.refreshKillSwitchNetworks()
	prev4, prev6 := f.tunnelReqV4.Load(), f.tunnelReqV6.Load()
	f.tunnelReqV4.Store(v4)
	f.tunnelReqV6.Store(v6)
	if err := f.reconcileLocked(); err != nil {
		f.tunnelReqV4.Store(prev4)
		f.tunnelReqV6.Store(prev6)
		f.reapplyLocked()
		return err
	}
	return nil
}

// doSetIndependentLockdown applies enabled, and on failure goes back to prev and its rules. prev
// comes from the caller, which may have set the flag already.
func (f *DarwinFirewall) doSetIndependentLockdown(enabled, prev bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.persistKillSwitch.Store(enabled)
	if err := f.reconcileLocked(); err != nil {
		f.persistKillSwitch.Store(prev)
		f.reapplyLocked()
		return err
	}
	return nil
}

func (f *DarwinFirewall) AddTunnelBypasses(iface string) error {
	if !f.IsEnabled() {
		return fmt.Errorf("kill switch must be enabled to add tunnel bypasses")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tunName = strings.Clone(iface)
	return f.reconcileLocked()
}

func (f *DarwinFirewall) RemoveTunnelBypasses(iface string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tunName == iface || iface == "" {
		f.tunName = ""
	}
	if !f.IsEnabled() {
		return nil
	}
	return f.reconcileLocked()
}

// SetProxyPort passes the UDP port a proxy tunnel's WireGuard socket is bound to.
// Port 0 removes it. Ports survive Disable, as they belong to running tunnels.
func (f *DarwinFirewall) SetProxyPort(handle int32, port uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if port == 0 {
		if _, ok := f.proxyPorts[handle]; !ok {
			return nil
		}
		delete(f.proxyPorts, handle)
	} else {
		if f.proxyPorts == nil {
			f.proxyPorts = make(map[int32]uint16)
		}
		f.proxyPorts[handle] = port
	}
	if !f.IsEnabled() {
		return nil
	}
	return f.reconcileLocked()
}

// SetProxyInbound opens a proxy tunnel's listeners to the local network. Nil removes them.
// They survive Disable, as they belong to running tunnels.
func (f *DarwinFirewall) SetProxyInbound(handle int32, ports []firewall.InboundPort) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(ports) == 0 {
		if _, ok := f.proxyInbound[handle]; !ok {
			return nil
		}
		delete(f.proxyInbound, handle)
	} else {
		if f.proxyInbound == nil {
			f.proxyInbound = make(map[int32][]firewall.InboundPort)
		}
		f.proxyInbound[handle] = slices.Clone(ports)
	}
	if !f.IsEnabled() {
		return nil
	}
	return f.reconcileLocked()
}

func (f *DarwinFirewall) proxyPortList() []uint16 {
	var out []uint16
	for _, p := range f.proxyPorts {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

func (f *DarwinFirewall) UpdatePermittedRoutes(routes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peerPass = append([]netip.Prefix(nil), routes...)
	if !f.IsEnabled() {
		return nil
	}
	return f.reconcileLocked()
}

func (f *DarwinFirewall) doAllowLocalNetworks(prefixes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.refreshKillSwitchNetworks()
	f.localNets = append([]netip.Prefix(nil), prefixes...)
	if !f.IsEnabled() {
		return nil
	}
	return f.reconcileLocked()
}

func (f *DarwinFirewall) SetTunnelScope(s firewall.Scope) error {
	err := f.setTunnelScope(s)
	// The kill switch's pass set follows the scope: the engines re-decide against it now.
	// Outside the lock, as they read the firewall.
	firewall.NotifyChange()
	return err
}

func (f *DarwinFirewall) setTunnelScope(s firewall.Scope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.refreshKillSwitchNetworks()
	f.scope = s
	if !f.IsEnabled() {
		return nil
	}
	return f.reconcileLocked()
}

func (f *DarwinFirewall) allowedNets() []netip.Prefix {
	ks := f.persistKillSwitch.Load()
	var out []netip.Prefix
	if req := f.tunnelReqV4.Load(); req || ks {
		out = append(out, firewall.Outside(true, f.scope, f.localNets, ks, req)...)
	}
	if req := f.tunnelReqV6.Load(); req || ks {
		out = append(out, firewall.Outside(false, f.scope, f.localNets, ks, req)...)
	}
	return out
}

func (f *DarwinFirewall) doRemoveLocalNetworks() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.refreshKillSwitchNetworks()
	f.localNets = nil
	if !f.IsEnabled() {
		return nil
	}
	return f.reconcileLocked()
}

func (f *DarwinFirewall) KillSwitchNetworks() []netip.Prefix {
	if p := f.ksNets.Load(); p != nil {
		return slices.Clone(*p)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return firewall.KillSwitchOutside(f.scope, f.localNets, f.tunnelReqV4.Load(), f.tunnelReqV6.Load())
}

// refreshKillSwitchNetworks recomputes KillSwitchNetworks after one of its inputs changed.
// Caller holds mu.
func (f *DarwinFirewall) refreshKillSwitchNetworks() {
	v := firewall.KillSwitchOutside(f.scope, f.localNets, f.tunnelReqV4.Load(), f.tunnelReqV6.Load())
	f.ksNets.Store(&v)
}

func (f *DarwinFirewall) LocalNetworks() []netip.Prefix {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.localNets)
}

func (f *DarwinFirewall) IsAllowLocalNetworksEnabled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.localNets) > 0
}

func (f *DarwinFirewall) doDisable() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.refreshKillSwitchNetworks()
	prev4, prev6 := f.tunnelReqV4.Load(), f.tunnelReqV6.Load()
	prevPersist := f.persistKillSwitch.Load()
	prevTun := f.tunName
	prevPeer := f.peerPass
	prevScope := f.scope
	f.tunnelReqV4.Store(false)
	f.tunnelReqV6.Store(false)
	f.persistKillSwitch.Store(false)
	f.tunName = ""
	f.peerPass = nil
	f.scope = firewall.Scope{}
	if err := f.reconcileLocked(); err != nil {
		f.scope = prevScope
		f.tunnelReqV4.Store(prev4)
		f.tunnelReqV6.Store(prev6)
		f.persistKillSwitch.Store(prevPersist)
		f.tunName = prevTun
		f.peerPass = prevPeer
		f.reapplyLocked()
		return err
	}
	return nil
}

// reapplyLocked loads the rules for the state a failed change restored. The failed reconcile may
// have loaded the new anchor before a later step failed, which would leave pf enforcing a state
// the firewall no longer reports. Caller holds f.mu.
func (f *DarwinFirewall) reapplyLocked() {
	if err := f.reconcileLocked(); err != nil {
		log.Error(tag, "restore pf rules: %v", err)
	}
}

func (f *DarwinFirewall) reconcileLocked() error {
	wantV4, wantV6 := f.anchorFamilies()

	if !wantV4 && !wantV6 {
		f.stopVMWatchLocked()
		f.vmIfaces = nil
		f.unloadAnchor()
		f.blockedV4.Store(false)
		f.blockedV6.Store(false)
		return nil
	}

	freshToken, err := f.ensurePF()
	if err != nil {
		return err
	}
	inserted, err := f.ensureAnchorCall()
	if err != nil {
		if freshToken {
			f.releasePFToken()
		}
		return err
	}
	prevVM := f.vmIfaces
	f.vmIfaces = listVMPassIfaces()
	if err := f.loadAnchor(wantV4, wantV6); err != nil {
		f.vmIfaces = prevVM
		f.abortNewAnchor(freshToken, inserted)
		return err
	}
	// Best effort. A missing legacy anchor is the common case.
	flushAnchor(pfLegacyAnchorName)
	if err := killBlockedPFStates(f.keepLocked()); err != nil {
		f.abortNewAnchor(freshToken, inserted)
		return err
	}
	f.blockedV4.Store(wantV4)
	f.blockedV6.Store(wantV6)
	if f.leftover {
		// The reload replaced the leftover anchor in one step, so their references can go.
		releaseSavedPFTokens(f.pfToken)
		f.leftover = false
	}
	f.startVMWatchLocked()
	log.Debug(tag, "pf kill switch active v4=%v v6=%v tun=%s vm=%v", wantV4, wantV6, f.tunName, f.vmIfaces)
	return nil
}

// ensurePF enables pf with a reference token. fresh is true only when this call took the token.
func (f *DarwinFirewall) ensurePF() (fresh bool, err error) {
	if f.pfToken != "" {
		return false, nil
	}
	out, err := exec.Command("pfctl", "-E").CombinedOutput()
	if err != nil && !strings.Contains(string(out), "already enabled") {
		// -E still prints Token on success; treat "already enabled" as ok
		if !strings.Contains(strings.ToLower(string(out)), "token") {
			return false, fmt.Errorf("pfctl -E: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	f.pfToken = parsePFToken(string(out))
	if f.pfToken == "" {
		return false, fmt.Errorf("pfctl -E returned no token (%s)", cleanPfctlOutput(out))
	}
	// Saved right away, so a later process can drop it even if this one crashes.
	if err := appendPFToken(f.pfToken); err != nil {
		log.Error(tag, "save pf token: %v", err)
	}
	return true, nil
}

// ensureAnchorCall inserts anchor "wgtunnel" into the live main ruleset when it is missing.
// A later pfctl -f /etc/pf.conf drops that call, so the reconcile and the watch loop check again.
func (f *DarwinFirewall) ensureAnchorCall() (inserted bool, err error) {
	present, err := hasPFAnchor(pfAnchorName)
	if err != nil {
		return false, err
	}
	if present {
		return false, nil
	}
	if err := addPFAnchor(pfAnchorName); err != nil {
		return false, err
	}
	return true, nil
}

// abortNewAnchor drops an anchor this attempt attached. A refresh that did not
// take the token or insert the call leaves the running ruleset in place.
func (f *DarwinFirewall) abortNewAnchor(freshToken, inserted bool) {
	if !freshToken && !inserted {
		return
	}
	flushAnchor(pfAnchorName)
	if inserted {
		if err := removePFAnchor(pfAnchorName); err != nil {
			log.Error(tag, "roll back pf anchor: %v", err)
		}
	}
	if freshToken {
		f.releasePFToken()
	}
}

func parsePFToken(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Token :") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Token :"))
		}
		if strings.HasPrefix(line, "Token:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Token:"))
		}
	}
	return ""
}

func (f *DarwinFirewall) loadAnchor(wantV4, wantV6 bool) error {
	rules := f.buildRules(wantV4, wantV6)
	// stdin rather than a file: nothing is left on disk to go stale between runs
	cmd := exec.Command("pfctl", "-a", pfAnchorName, "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	out, err := cmd.CombinedOutput()
	if err != nil {
		// pfctl reports syntax errors as <file>:<line>: ... so the numbered ruleset is what
		// makes the failure actionable
		log.Error(tag, "pf anchor %s rejected ruleset:\n%s", pfAnchorName, numberLines(rules))
		return fmt.Errorf("pfctl -a %s -f -: %v (%s)", pfAnchorName, err, cleanPfctlOutput(out))
	}
	return nil
}

// unloadAnchor always flushes the anchor body, so a failed remove of the call
// leaves an empty anchor in the main ruleset and no block rules.
func (f *DarwinFirewall) unloadAnchor() {
	if err := removePFAnchor(pfAnchorName); err != nil {
		log.Error(tag, "remove pf anchor call: %v", err)
	}
	flushAnchor(pfAnchorName)
	flushAnchor(pfLegacyAnchorName)
	f.releasePFToken()
	releaseSavedPFTokens("")
	f.leftover = false
}

func flushAnchor(name string) {
	_, _ = exec.Command("pfctl", "-a", name, "-F", "all").CombinedOutput()
}

func (f *DarwinFirewall) releasePFToken() {
	if f.pfToken == "" {
		return
	}
	_, _ = exec.Command("pfctl", "-X", f.pfToken).CombinedOutput()
	f.pfToken = ""
}

// cleanPfctlOutput drops the lines Apple's pfctl prints on every invocation regardless of
// outcome
func cleanPfctlOutput(out []byte) string {
	var kept []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "",
			strings.Contains(line, "ALTQ"),
			strings.Contains(line, "Use of -f option"),
			strings.Contains(line, "present in the main ruleset"),
			strings.Contains(line, "See /etc/pf.conf"):
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "; ")
}

func numberLines(s string) string {
	var b strings.Builder
	for i, line := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		fmt.Fprintf(&b, "%3d  %s\n", i+1, line)
	}
	return b.String()
}

func (f *DarwinFirewall) buildRules(wantV4, wantV6 bool) string {
	var b strings.Builder
	b.WriteString("# wgtunnel kill-switch anchor (ephemeral)\n")

	pass := prefixTable(f.allowedNets())
	writeTable(&b, "wgtunnel_pass", pass)
	peers := prefixTable(f.peerPass)
	writeTable(&b, "wgtunnel_peers", peers)
	var guestRoutes []string
	if len(f.vmIfaces) > 0 {
		writeTable(&b, "wgtunnel_private", prefixTable(firewall.PrivateRanges))
		guestRoutes = prefixTable(firewall.PrivateRoutes(f.scope))
		writeTable(&b, "wgtunnel_guest_routes", guestRoutes)
	}
	inbound := firewall.InboundPortList(f.proxyInbound)
	if len(inbound) > 0 {
		writeTable(&b, "wgtunnel_lan", prefixTable(firewall.LocalSources))
	}

	// flags any picks up TCP mid-stream. With the default S/SA, a connection
	// opened while pf was off has no state and gets dropped.
	b.WriteString("pass quick on lo0 all flags any\n")
	if f.tunName != "" && safeIface(f.tunName) {
		fmt.Fprintf(&b, "pass quick on %s all flags any\n", f.tunName)
	}
	// A NAT guest arrives on a virtual NIC. Passing what it sends beyond the local
	// networks lets the host forward it into the tun. if-bound keeps the state on
	// that NIC, so the forwarded packet can't ride it out the physical NIC past the
	// block below. Traffic between the host and the guest is local network traffic
	// and passes only where the table above allows it, as on the physical NIC. The
	// tunnel's own routes inside private space, such as a corporate subnet, pass too,
	// as on Windows. DHCP lets the guest get its address from the host. Bridges that
	// aren't virtual are not in this list.
	for _, name := range f.vmIfaces {
		if name == f.tunName || !safeIface(name) {
			continue
		}
		fmt.Fprintf(&b, "pass in quick on %s from any to ! <wgtunnel_private> flags any keep state (if-bound)\n", name)
		if len(guestRoutes) > 0 {
			fmt.Fprintf(&b, "pass in quick on %s from any to <wgtunnel_guest_routes> flags any keep state (if-bound)\n", name)
		}
		// DHCP between the guest and the host only, its state kept on the virtual NIC
		fmt.Fprintf(&b, "pass in quick on %s proto udp from port 68 to { 255.255.255.255, (%s) } port 67 keep state (if-bound)\n", name, name)
		fmt.Fprintf(&b, "pass out quick on %s proto udp from port 67 to port 68 keep state (if-bound)\n", name)
	}

	// Bootstrap sockets are marked via IP_TOS/IPV6_TCLASS. Any process can set
	// that mark, so it only counts from root, which the daemon runs as.
	fmt.Fprintf(&b, "pass out quick proto { tcp udp } all tos 0x%02x user root flags any\n", mark.DarwinBootstrapTOS)
	// pf never matches tos on IPv6, so the daemon binds its IPv6 sockets in reserved local ports
	if wantV6 {
		writePortPass(&b, mark.DarwinBootstrapPorts6)
	}

	// The split tunneling engine's bypass sockets, root only like the bootstrap's. With the kill
	// switch on they're dropped, and bypassed apps reach only the local networks passed below.
	if !f.persistKillSwitch.Load() {
		fmt.Fprintf(&b, "pass out quick proto { tcp udp } all tos 0x%02x user root flags any\n", mark.DarwinAppBypassTOS)
		if wantV6 {
			writePortPass(&b, mark.DarwinAppBypassPorts6)
		}
	}

	// Root only, as macOS lets any app bind port 68. The DHCP client runs as root.
	b.WriteString("pass out quick proto udp from port 68 to port 67 user root\n")
	b.WriteString("pass in quick proto udp from port 67 to port 68 user root\n")

	if wantV6 {
		// NDP: router solicit/advert, neighbor solicit/advert, redirect (RFC 4861 types
		// 133-137). Numeric so there's no pf keyword spelling to get wrong - an unknown name is
		// a syntax error that rejects the whole anchor and leaves no kill switch at all.
		b.WriteString("pass quick inet6 proto 58 icmp6-type { 133, 134, 135, 136, 137 }\n")
	}
	// Root only, so another app can't use the port while ours isn't holding it. Inbound state
	// would otherwise pass that app's replies too.
	for _, port := range f.proxyPortList() {
		fmt.Fprintf(&b, "pass in quick proto udp to port %d user root\n", port)
		fmt.Fprintf(&b, "pass out quick proto udp from port %d user root\n", port)
	}
	// Local devices may connect to proxies bound to a network address. The state passes the replies.
	for _, p := range inbound {
		fmt.Fprintf(&b, "pass in quick proto %s from <wgtunnel_lan> to port %d flags any\n", p.Proto, p.Port)
	}
	if len(pass) > 0 {
		b.WriteString("pass in quick from <wgtunnel_pass> to any flags any\n")
		b.WriteString("pass out quick from any to <wgtunnel_pass> flags any\n")
	}
	// Peer endpoints are open to the tunnel's own UDP from the daemon only, as on Linux
	// (fwmark) and Windows (daemon AppID). Anything else to the server goes in the tunnel
	// or, for a server on the LAN, through the local networks allowed above.
	if len(peers) > 0 {
		b.WriteString("pass out quick proto udp from any to <wgtunnel_peers> user root\n")
		b.WriteString("pass in quick proto udp from <wgtunnel_peers> to any user root\n")
	}
	// Outbound return is quick, so it wins over the drop below it. Inbound does
	// not match "out" and falls through to the drop.
	if wantV4 {
		b.WriteString("block return out quick inet all\n")
		b.WriteString("block drop quick inet all\n")
	}
	if wantV6 {
		b.WriteString("block return out quick inet6 all\n")
		b.WriteString("block drop quick inet6 all\n")
	}
	return b.String()
}

// writePortPass passes the daemon's IPv6 sockets bound in r. Root only, like the tos rules.
func writePortPass(b *strings.Builder, r mark.PortRange) {
	fmt.Fprintf(b, "pass out quick inet6 proto { tcp udp } from any port %d:%d user root flags any\n", r.First, r.Last)
}

// keepLocked describes the traffic the anchor passes, for the state kill.
func (f *DarwinFirewall) keepLocked() pfKeep {
	k := pfKeep{tun: f.tunName, proxyPorts: f.proxyPortList(), vmIfaces: f.vmIfaces}
	k.inbound = firewall.InboundPortList(f.proxyInbound)
	k.pass = append(k.pass, f.allowedNets()...)
	k.peers = append(k.peers, f.peerPass...)
	if f.tunName != "" {
		k.tunNets = ifacePrefixes(f.tunName)
	}
	return k
}

func ifacePrefixes(name string) []netip.Prefix {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		p, err := netip.ParsePrefix(ipn.String())
		if err != nil {
			continue
		}
		out = append(out, p.Masked())
	}
	return out
}

func prefixTable(prefixes []netip.Prefix) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		s := p.Masked().String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func writeTable(b *strings.Builder, name string, entries []string) {
	if len(entries) == 0 {
		fmt.Fprintf(b, "table <%s> persist\n", name)
		return
	}
	fmt.Fprintf(b, "table <%s> persist { %s }\n", name, strings.Join(entries, ", "))
}

// The kill switch and local network changes, reported to firewall.OnChange after the lock is
// released. Turning the kill switch on is reported before the rules change as well, so per-app
// split tunneling cuts its bypassed connections first and none of them is open while the rules
// go in.
func (f *DarwinFirewall) SetIndependentLockdown(enabled bool) error {
	// A failed change keeps the earlier state and reloads its rules, as on Linux and Windows, so
	// the app can show the kill switch as it really is.
	prev := f.persistKillSwitch.Load()
	if enabled {
		f.persistKillSwitch.Store(true)
		firewall.NotifyChange()
	}
	err := f.doSetIndependentLockdown(enabled, prev)
	firewall.NotifyChange()
	return err
}

func (f *DarwinFirewall) AllowLocalNetworks(prefixes []netip.Prefix) error {
	err := f.doAllowLocalNetworks(prefixes)
	firewall.NotifyChange()
	return err
}

func (f *DarwinFirewall) RemoveLocalNetworks() error {
	err := f.doRemoveLocalNetworks()
	firewall.NotifyChange()
	return err
}

func (f *DarwinFirewall) Disable() error {
	err := f.doDisable()
	firewall.NotifyChange()
	return err
}
