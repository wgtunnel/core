// Copyright (c) 2026 Zane Schepke / WG Tunnel
//
// Portions of this file are derived from Tailscale
// Copyright (c) Tailscale Inc & contributors
// Licensed under the BSD 3-Clause License
// See NOTICE and LICENSES/BSD-3-Clause.txt in the project root

//go:build linux && !android

package osfirewall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"github.com/wgtunnel/backend/instance"
	"github.com/wgtunnel/backend/ipstack"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/vpn/firewall"
	"github.com/wgtunnel/backend/vpn/firewall/mark"
	"golang.org/x/sys/unix"
)

// Named after the instance in New, so a beta install's rules never touch release's. Release
// keeps the names it always had.
var (
	tableName             = instance.Default
	legacyJumpInput       = instance.Default + "-input"
	legacyJumpOutput      = instance.Default + "-output"
	legacyJumpForward     = instance.Default + "-forward"
	legacyJumpPostrouting = instance.Default + "-postrouting"
)

func useInstanceNames() {
	n := instance.Name()
	tableName = n
	legacyJumpInput = n + "-input"
	legacyJumpOutput = n + "-output"
	legacyJumpForward = n + "-forward"
	legacyJumpPostrouting = n + "-postrouting"
}

const (
	// Hook chains in our private table
	chainNameInput  = "input"
	chainNameOutput = "output"
	// Forwarded traffic, from containers and VMs: it never passes input or output, so without
	// this chain it would leave past the kill switch.
	chainNameForward = "forward"
	// Forwarded traffic from an allowed range jumps here, and passes if it is to one too: two
	// rules a range rather than one a pair, which a few hundred ranges would make tens of
	// thousands of
	chainNameLocalPass = "local-pass"

	legacyTableFilter      = "filter"
	legacyTableNat         = "nat"
	legacyChainInput       = "INPUT"
	legacyChainOutput      = "OUTPUT"
	legacyChainForward     = "FORWARD"
	legacyChainPostrouting = "POSTROUTING"

	tag = "LinuxFirewall"
)

type LinuxFirewall struct {
	// mu serializes changes, as proxy tunnels report their listeners from their own goroutines
	mu   sync.Mutex
	conn *nftables.Conn
	nft4 *nftable // IPv4 tables, never nil
	nft6 *nftable // IPv6 tables or nil if no IPv6 support

	v6Available bool

	tunnelReqV4       atomic.Bool
	tunnelReqV6       atomic.Bool
	persistKillSwitch atomic.Bool

	blockedV4 atomic.Bool
	blockedV6 atomic.Bool

	localAddrRules []*nftables.Rule // For tracking AllowedLocalNetworks rules
	localNets      []netip.Prefix   // local networks the kill switch lets through
	scope          firewall.Scope   // what the active tunnel routes, see firewall.Outside
	appliedPass    []netip.Prefix   // what the accept rules in place let through
	// ksNets is KillSwitchNetworks, kept current under mu and read without it: the split engines
	// ask on every decision, and mu is held through whole nft batches
	ksNets      atomic.Pointer[[]netip.Prefix]
	tunnelRules map[string][]*nftables.Rule // For tracking iface tunnel bypass rules

	proxyInbound      map[int32][]firewall.InboundPort // proxy listeners open to the local network
	hairpin           []string                         // bridges whose same-bridge forwarding is accepted
	hairpinStop       chan struct{}                    // closes the bridge watch, nil when none runs
	proxyInboundRules []*nftables.Rule

	// tables an earlier process left, until taken over or removed
	leftover bool
}

func (f *LinuxFirewall) IsPersistent() bool {
	return f.persistKillSwitch.Load()
}

func (f *LinuxFirewall) SetPersist(enabled bool) {
	// The split engines follow the flag through change notices alone
	if f.persistKillSwitch.Swap(enabled) != enabled {
		firewall.NotifyChange()
	}
}

func New() (firewall.Firewall, error) {
	useInstanceNames()
	conn, err := nftables.New(nftables.WithSockOptions(largeBuffers))
	if err != nil {
		return nil, fmt.Errorf("nftables connection: %w", err)
	}

	nft4 := &nftable{Proto: nftables.TableFamilyIPv4}

	supportsV6 := ipstack.IPv6()

	var nft6 *nftable
	if supportsV6 {
		nft6 = &nftable{Proto: nftables.TableFamilyIPv6}
	}
	log.Debug(tag, "nftables mode, v6 support: %v", supportsV6)

	f := &LinuxFirewall{
		conn:        conn,
		nft4:        nft4,
		nft6:        nft6,
		v6Available: supportsV6,
		tunnelRules: make(map[string][]*nftables.Rule),
	}
	for _, family := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		if t, err := getTableIfExists(conn, family, tableName); err == nil && t != nil {
			f.leftover = true
		}
	}
	return f, nil
}

func (f *LinuxFirewall) HasLeftoverRules() bool { return f.leftover }

// Release has nothing to do, nftables keeps the tables after this process exits.
func (f *LinuxFirewall) Release(bool) error { return nil }

// SetAcrossReboot has nothing to do, the early boot unit puts the rules back after a reboot.
func (f *LinuxFirewall) SetAcrossReboot(bool) error { return nil }

func (f *LinuxFirewall) AddTunnelBypasses(iface string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.IsEnabled() {
		return errors.New("kill switch must be enabled to add tunnel bypasses")
	}
	iface = strings.Clone(iface)

	// remove old rules
	_ = f.removeTunnelBypasses(iface)

	var newRules []*nftables.Rule

	for _, table := range f.getTables() {
		outputChain, err := getChainFromTable(f.conn, table.Filter, chainNameOutput)
		if err != nil {
			return fmt.Errorf("get output chain: %w", err)
		}

		// Replies come in through the kill switch's own established rule (addKillSwitchRules)

		// add tunnel interface bypass rule
		tunnelBypassRule := tunnelOifAcceptRule(table.Filter, outputChain, iface)
		existing, _ := findRule(f.conn, tunnelBypassRule)
		if existing == nil {
			f.conn.InsertRule(tunnelBypassRule)
			newRules = append(newRules, tunnelBypassRule)
		}

		// A container's or VM's traffic into the tunnel, and back
		if fwd, err := getChainFromTable(f.conn, table.Filter, chainNameForward); err == nil {
			for _, rule := range tunnelForwardRules(table.Filter, fwd, iface) {
				if existing, _ := findRule(f.conn, rule); existing == nil {
					f.conn.InsertRule(rule)
					newRules = append(newRules, rule)
				}
			}
		}
	}

	if err := f.conn.Flush(); err != nil {
		return fmt.Errorf("flush after adding tunnel bypasses: %w", err)
	}

	if f.tunnelRules == nil {
		f.tunnelRules = make(map[string][]*nftables.Rule)
	}
	f.tunnelRules[iface] = newRules

	log.Debug(tag, "Added/Updated tunnel bypasses for iface %s", iface)
	return nil
}

func (f *LinuxFirewall) RemoveTunnelBypasses(iface string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.removeTunnelBypasses(iface)
}

func (f *LinuxFirewall) removeTunnelBypasses(iface string) error {
	if !f.IsEnabled() {
		log.Debug(tag, "Firewall is not enabled, skipping")
		return nil
	}
	iface = strings.Clone(iface)

	if rules, ok := f.tunnelRules[iface]; ok {
		for _, rule := range rules {
			f.conn.DelRule(rule)
		}
		delete(f.tunnelRules, iface)
		if err := f.conn.Flush(); err != nil {
			log.Debug(tag, "flush tracked tunnel bypasses for %s: %v (continuing)", iface, err)
		}
	}

	// Tracking can miss leftover kernel rules (JNI string key, previous
	// process, or "already exists"). Reconstruct and delete by content.
	for _, table := range f.getTables() {
		if table.Filter == nil {
			continue
		}
		outputChain, err := getChainFromTable(f.conn, table.Filter, chainNameOutput)
		if err != nil {
			continue
		}
		f.deleteMatchingRule(tunnelOifAcceptRule(table.Filter, outputChain, iface))
		if fwd, err := getChainFromTable(f.conn, table.Filter, chainNameForward); err == nil {
			for _, rule := range tunnelForwardRules(table.Filter, fwd, iface) {
				f.deleteMatchingRule(rule)
			}
		}
	}

	if err := f.conn.Flush(); err != nil {
		return fmt.Errorf("flush after removing tunnel bypasses: %w", err)
	}

	log.Debug(tag, "Removed tunnel bypasses for iface %s", iface)
	return nil
}

func tunnelOifAcceptRule(table *nftables.Table, chain *nftables.Chain, iface string) *nftables.Rule {
	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{
				Key:      expr.MetaKeyOIFNAME,
				Register: 1,
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte(iface + "\x00"),
			},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

func (f *LinuxFirewall) deleteMatchingRule(template *nftables.Rule) {
	existing, err := findRule(f.conn, template)
	if err != nil {
		log.Error(tag, "Failed to find rule to delete in chain %s: %v", template.Chain.Name, err)
		return
	}
	if existing == nil {
		// nothing to do
		return
	}
	if err := f.conn.DelRule(existing); err != nil {
		log.Error(tag, "Failed to delete rule in chain %s: %v", template.Chain.Name, err)
	}
}

func (f *LinuxFirewall) doDisable() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.refreshKillSwitchNetworks()
	// No IsEnabled shortcut, the tables may belong to an earlier process.
	for _, family := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		if err := deleteTableIfExists(f.conn, family, tableName); err != nil {
			log.Error(tag, "delete %s table (%v): %v", tableName, family, err)
		}
	}
	if err := f.cleanupLegacySharedTables(); err != nil {
		log.Error(tag, "cleanup legacy filter/nat jumps: %v", err)
	}

	f.localAddrRules = nil
	f.proxyInboundRules = nil
	f.stopHairpinWatch()
	f.hairpin = nil
	f.appliedPass = nil
	f.tunnelRules = make(map[string][]*nftables.Rule)
	f.nft4.Filter, f.nft4.Nat = nil, nil
	if f.nft6 != nil {
		f.nft6.Filter, f.nft6.Nat = nil, nil
	}

	f.blockedV4.Store(false)
	f.blockedV6.Store(false)
	f.tunnelReqV4.Store(false)
	f.tunnelReqV6.Store(false)
	f.persistKillSwitch.Store(false)
	f.leftover = false
	f.scope = firewall.Scope{}

	log.Debug(tag, "Firewall cleaned up and kill switch disabled")
	return nil
}

func (f *LinuxFirewall) doAllowLocalNetworks(prefixes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.refreshKillSwitchNetworks()
	f.localNets = append([]netip.Prefix(nil), prefixes...)
	f.removeLocalAddrRules()
	if !f.IsEnabled() {
		// Applied by reconcile once blocking starts
		return nil
	}
	return f.applyLocalNets()
}

func (f *LinuxFirewall) SetTunnelScope(s firewall.Scope) error {
	err := f.setTunnelScope(s)
	// The kill switch's pass set follows the scope: the engines re-decide against it now.
	// Outside the lock, as they read the firewall.
	firewall.NotifyChange()
	return err
}

func (f *LinuxFirewall) setTunnelScope(s firewall.Scope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.refreshKillSwitchNetworks()
	f.scope = s
	f.removeLocalAddrRules()
	if !f.IsEnabled() {
		return nil
	}
	return f.applyLocalNets()
}

func (f *LinuxFirewall) allowedNets() []netip.Prefix {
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

// applyLocalNets adds accept rules for localNets and the tunnel's exceptions on every blocking
// table.
func (f *LinuxFirewall) applyLocalNets() (err error) {
	prefixes := f.allowedNets()
	// Recorded once the rules are in, so a failed attempt is made again on the next reconcile
	f.appliedPass = nil
	defer func() {
		if err == nil {
			f.appliedPass = prefixes
		}
	}()
	if len(prefixes) == 0 {
		return nil
	}

	// Accept on input and output, before the terminal drop. A prefix only goes
	// on the table of its own family. The kernel accepts the other family's
	// payload compare, but that compare does not match the addresses.
	for _, table := range f.getTables() {
		for _, chainName := range []string{chainNameInput, chainNameOutput, chainNameForward} {
			chain, err := getChainFromTable(f.conn, table.Filter, chainName)
			if err != nil {
				return fmt.Errorf("get %s chain: %w", chainName, err)
			}

			// Read once, not per rule: a few hundred ranges would take minutes
			inChain, err := f.conn.GetRules(table.Filter, chain)
			if err != nil {
				return fmt.Errorf("get %s rules: %w", chainName, err)
			}
			var pass *nftables.Chain
			var inPass []*nftables.Rule
			if chainName == chainNameForward {
				// Made here, not with the table, so tables an earlier version left get it too
				pass = f.conn.AddChain(&nftables.Chain{Name: chainNameLocalPass, Table: table.Filter})
				if err := f.conn.Flush(); err != nil {
					return fmt.Errorf("add %s chain: %w", chainNameLocalPass, err)
				}
				if inPass, err = f.conn.GetRules(table.Filter, pass); err != nil {
					return fmt.Errorf("get %s rules: %w", chainNameLocalPass, err)
				}
			}
			if existingDrop := matchRule(inChain, createDropRule(table.Filter, chain)); existingDrop != nil {
				f.conn.DelRule(existingDrop)
			}

			for _, prefix := range prefixes {
				if !prefixMatchesTable(prefix, table.Proto) {
					continue
				}
				if prefix.Addr().Is6() && !f.v6Available {
					continue
				}
				// Forwarded traffic passes only between two allowed ranges, a guest on its
				// private network and the LAN, both ways. Matching one end alone would let
				// a guest's private source address carry it to the internet. From an allowed
				// range it jumps to the local pass chain, which accepts it to one.
				var rules []*nftables.Rule
				if chainName == chainNameForward {
					from, err := rangeRule(table.Filter, chain, prefix, expr.VerdictAccept, true)
					if err != nil {
						return fmt.Errorf("create forward rule for %v: %w", prefix, err)
					}
					from.Exprs[len(from.Exprs)-1] = &expr.Verdict{Kind: expr.VerdictJump, Chain: chainNameLocalPass}
					to, err := createRangeRule(table.Filter, pass, prefix, expr.VerdictAccept)
					if err != nil {
						return fmt.Errorf("create forward rule for %v: %w", prefix, err)
					}
					for _, r := range []*nftables.Rule{to, from} {
						in := inChain
						if r.Chain == pass {
							in = inPass
						}
						if matchRule(in, r) == nil {
							f.conn.AddRule(r)
							f.localAddrRules = append(f.localAddrRules, r)
						}
					}
					continue
				} else {
					rule, err := createRangeRule(table.Filter, chain, prefix, expr.VerdictAccept)
					if err != nil {
						return fmt.Errorf("create bypass rule for %v: %w", prefix, err)
					}
					rules = append(rules, rule)
				}
				for _, rule := range rules {
					if matchRule(inChain, rule) == nil {
						f.conn.AddRule(rule)
						f.localAddrRules = append(f.localAddrRules, rule)
					}
				}
			}

			dropRule := createDropRule(table.Filter, chain)
			f.conn.AddRule(dropRule)
		}
	}

	if err := f.conn.Flush(); err != nil {
		return fmt.Errorf("flush after bypassing local addrs: %w", err)
	}

	log.Debug(tag, "Bypassed local addrs: %v", prefixes)
	return nil
}

func (f *LinuxFirewall) doRemoveLocalNetworks() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.refreshKillSwitchNetworks()
	f.localNets = nil
	f.removeLocalAddrRules()
	if !f.IsEnabled() {
		return nil
	}
	return f.applyLocalNets()
}

// removeLocalAddrRules deletes the tracked accept rules. They are re-found first, as a rule
// kept from AddRule has no kernel handle to delete by.
func (f *LinuxFirewall) removeLocalAddrRules() {
	if len(f.localAddrRules) == 0 {
		return
	}
	f.appliedPass = nil
	// Each chain read once, not per rule
	read := map[*nftables.Chain][]*nftables.Rule{}
	for _, rule := range f.localAddrRules {
		in, ok := read[rule.Chain]
		if !ok {
			var err error
			if in, err = f.conn.GetRules(rule.Table, rule.Chain); err != nil {
				log.Error(tag, "Failed to read chain %s: %v", rule.Chain.Name, err)
			}
			read[rule.Chain] = in
		}
		if existing := matchRule(in, rule); existing != nil {
			if err := f.conn.DelRule(existing); err != nil {
				log.Error(tag, "Failed to delete rule in chain %s: %v", rule.Chain.Name, err)
			}
		}
	}
	f.localAddrRules = nil
	if err := f.conn.Flush(); err != nil {
		log.Error(tag, "Flush after removing local addr rules: %v", err)
	}
}

func (f *LinuxFirewall) KillSwitchNetworks() []netip.Prefix {
	if p := f.ksNets.Load(); p != nil {
		return slices.Clone(*p)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return firewall.KillSwitchOutside(f.scope, f.localNets, f.tunnelReqV4.Load(), f.tunnelReqV6.Load())
}

// refreshKillSwitchNetworks recomputes KillSwitchNetworks after one of its inputs changed.
// Caller holds mu.
func (f *LinuxFirewall) refreshKillSwitchNetworks() {
	v := firewall.KillSwitchOutside(f.scope, f.localNets, f.tunnelReqV4.Load(), f.tunnelReqV6.Load())
	f.ksNets.Store(&v)
}

func (f *LinuxFirewall) LocalNetworks() []netip.Prefix {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.localNets)
}

func (f *LinuxFirewall) IsAllowLocalNetworksEnabled() bool {
	return len(f.localNets) > 0
}

func prefixMatchesTable(prefix netip.Prefix, family nftables.TableFamily) bool {
	if prefix.Addr().Is4() {
		return family == nftables.TableFamilyIPv4
	}
	return family == nftables.TableFamilyIPv6
}

func (f *LinuxFirewall) IsEnabled() bool {
	return f.blockedV4.Load() || f.blockedV6.Load()
}

type nftable struct {
	Proto  nftables.TableFamily
	Filter *nftables.Table
	Nat    *nftables.Table
}

type chainInfo struct {
	table         *nftables.Table
	name          string
	chainType     nftables.ChainType
	chainHook     *nftables.ChainHook
	chainPriority *nftables.ChainPriority
	chainPolicy   *nftables.ChainPolicy
}

var ErrChainNotFound = errors.New("chain not found")

type errorChainNotFound struct {
	chainName string
	tableName string
}

func (e errorChainNotFound) Error() string {
	return fmt.Sprintf("chain %s not found in table %s", e.chainName, e.tableName)
}

func (e errorChainNotFound) Is(target error) bool {
	return target == ErrChainNotFound
}

// newLoadDportExpr loads dport to register
func newLoadDportExpr(destReg uint32) expr.Any {
	return &expr.Payload{
		DestRegister: destReg,
		Base:         expr.PayloadBaseTransportHeader,
		Offset:       2,
		Len:          2,
	}
}

// deleteTableIfExists deletes a nftables table if it exists.
func deleteTableIfExists(c *nftables.Conn, family nftables.TableFamily, name string) error {
	t, err := getTableIfExists(c, family, name)
	if err != nil {
		return fmt.Errorf("get table: %w", err)
	}
	if t == nil {
		return nil // Not exist
	}
	c.DelTable(t)
	if err := c.Flush(); err != nil {
		return fmt.Errorf("del table: %w", err)
	}
	return nil
}

// getTableIfExists returns the table if it exists.
func getTableIfExists(c *nftables.Conn, family nftables.TableFamily, name string) (*nftables.Table, error) {
	tables, err := c.ListTables()
	if err != nil {
		return nil, fmt.Errorf("get tables: %w", err)
	}
	for _, table := range tables {
		if table.Name == name && table.Family == family {
			return table, nil
		}
	}
	return nil, nil
}

// createTableIfNotExist creates a nftables table if not exist.
func createTableIfNotExist(c *nftables.Conn, family nftables.TableFamily, name string) (*nftables.Table, error) {
	if t, err := getTableIfExists(c, family, name); err != nil {
		return nil, fmt.Errorf("get table: %w", err)
	} else if t != nil {
		return t, nil
	}
	t := c.AddTable(&nftables.Table{
		Family: family,
		Name:   name,
	})
	if err := c.Flush(); err != nil {
		return nil, fmt.Errorf("add table: %w", err)
	}
	return t, nil
}

// getChainFromTable returns the chain if it exists.
// largeBuffers lets one batch carry a few thousand rules: netlink refuses a batch larger than the
// socket's send buffer, and the kernel's echo of every rule added fills the receive one. Forced
// past the system's limit where the process may (CAP_NET_ADMIN), else as large as it allows.
func largeBuffers(c *netlink.Conn) error {
	const size = 8 << 20
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	_ = rc.Control(func(fd uintptr) {
		for _, o := range [][2]int{{unix.SO_SNDBUFFORCE, unix.SO_SNDBUF}, {unix.SO_RCVBUFFORCE, unix.SO_RCVBUF}} {
			if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, o[0], size) != nil {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, o[1], size)
			}
		}
	})
	return nil
}

func getChainFromTable(c *nftables.Conn, table *nftables.Table, name string) (*nftables.Chain, error) {
	chains, err := c.ListChainsOfTableFamily(table.Family)
	if err != nil {
		return nil, fmt.Errorf("list chains: %w", err)
	}
	for _, chain := range chains {
		if chain.Table.Name == table.Name && chain.Name == name {
			return chain, nil
		}
	}
	return nil, errorChainNotFound{chainName: name, tableName: table.Name}
}

// createChainIfNotExist creates a chain if not exist.
func createChainIfNotExist(c *nftables.Conn, cinfo chainInfo) error {
	_, err := getOrCreateChain(c, cinfo)
	return err
}

func getOrCreateChain(c *nftables.Conn, cinfo chainInfo) (*nftables.Chain, error) {
	chain, err := getChainFromTable(c, cinfo.table, cinfo.name)
	if err != nil && !errors.Is(err, ErrChainNotFound) {
		return nil, fmt.Errorf("get chain: %w", err)
	} else if err == nil {
		// Existing chain; check compatibility if needed
		return chain, nil
	}

	chain = c.AddChain(&nftables.Chain{
		Name:     cinfo.name,
		Table:    cinfo.table,
		Type:     cinfo.chainType,
		Hooknum:  cinfo.chainHook,
		Priority: cinfo.chainPriority,
		Policy:   cinfo.chainPolicy,
	})

	if err := c.Flush(); err != nil {
		return nil, fmt.Errorf("add chain: %w", err)
	}

	return chain, nil
}

// deleteChainIfExists deletes a chain if it exists.
func deleteChainIfExists(c *nftables.Conn, table *nftables.Table, name string) error {
	chain, err := getChainFromTable(c, table, name)
	if err != nil && !errors.Is(err, errorChainNotFound{table.Name, name}) {
		return fmt.Errorf("get chain: %w", err)
	} else if err != nil {
		return nil // Not exist
	}

	c.FlushChain(chain)
	c.DelChain(chain)

	if err := c.Flush(); err != nil {
		return fmt.Errorf("flush and delete chain: %w", err)
	}

	return nil
}

// getTables returns the tables currently under kill-switch enforcement.
func (f *LinuxFirewall) getTables() []*nftable {
	var tables []*nftable
	if f.blockedV4.Load() {
		tables = append(tables, f.nft4)
	}
	if f.blockedV6.Load() && f.nft6 != nil {
		tables = append(tables, f.nft6)
	}
	return tables
}

// tablesToEnable returns the tables that need to be newly created for this reconcile pass -
// i.e. wanted families that aren't already under enforcement.
func (f *LinuxFirewall) tablesToEnable(wantV4, wantV6 bool) []*nftable {
	var tables []*nftable
	if wantV4 && !f.blockedV4.Load() {
		tables = append(tables, f.nft4)
	}
	if wantV6 && f.v6Available && !f.blockedV6.Load() {
		tables = append(tables, f.nft6)
	}
	return tables
}

// getNFTByAddr selects v4/v6 table by addr family.
func (f *LinuxFirewall) getNFTByAddr(addr netip.Addr) (*nftable, error) {
	if addr.Is6() && !f.v6Available {
		return nil, fmt.Errorf("nftables for IPv6 not available")
	}
	if addr.Is6() {
		return f.nft6, nil
	}
	return f.nft4, nil
}

// findRule finds a rule by matching expressions.
func findRule(conn *nftables.Conn, rule *nftables.Rule) (*nftables.Rule, error) {
	rules, err := conn.GetRules(rule.Table, rule.Chain)
	if err != nil {
		return nil, fmt.Errorf("get rules: %w", err)
	}
	return matchRule(rules, rule), nil
}

// matchRule is the rule in rules that rule describes, nil if none, as findRule matches.
func matchRule(rules []*nftables.Rule, rule *nftables.Rule) *nftables.Rule {
	for _, r := range rules {
		// A tagged rule is found by its tag: the library reads some expressions back without
		// them, like the socket match, so comparing those would never match.
		if len(rule.UserData) > 0 {
			if bytes.Equal(r.UserData, rule.UserData) {
				return r
			}
			continue
		}
		if len(r.Exprs) != len(rule.Exprs) {
			continue
		}
		match := true
		for i, e := range r.Exprs {
			if _, ok := e.(*expr.Counter); ok {
				continue // Skip counters
			}
			if !reflect.DeepEqual(e, rule.Exprs[i]) {
				match = false
				break
			}
		}
		if match {
			return r
		}
	}
	return nil
}

// reconcile brings actual nftables enforcement in line with the active tunnel and kill switch requirements
func (f *LinuxFirewall) reconcile() error {
	if err := f.reconcileFamilies(); err != nil {
		return err
	}
	// The kill switch or the tunnel's requirement changing changes what may pass, see
	// firewall.Outside. Between the delete and the add nothing extra passes.
	if f.IsEnabled() {
		f.startHairpinWatch()
		f.syncHairpin()
	} else {
		f.stopHairpinWatch()
		f.hairpin = nil
	}
	if f.IsEnabled() && !slices.Equal(f.allowedNets(), f.appliedPass) {
		f.removeLocalAddrRules()
		if err := f.applyLocalNets(); err != nil {
			return fmt.Errorf("allow outside ranges: %w", err)
		}
	}
	return f.syncAppBypass()
}

// syncAppBypass lets the split tunneling engine's bypass sockets out while only a full tunnel's
// requirement blocks: bypassed apps work with the kill switch off. With the kill switch on they're
// dropped, and reach only local networks through those accept rules. The engine drops them too;
// this is the kernel's half.
func (f *LinuxFirewall) syncAppBypass() error {
	allow := !f.persistKillSwitch.Load()
	changed := false
	for _, table := range f.getTables() {
		out, err := getChainFromTable(f.conn, table.Filter, chainNameOutput)
		if err != nil {
			return fmt.Errorf("get output chain: %w", err)
		}
		rule := createFwmarkRule(table.Filter, out, mark.LinuxAppBypassMarkNum)
		existing, err := findRule(f.conn, rule)
		if err != nil {
			return fmt.Errorf("find app bypass rule: %w", err)
		}
		switch {
		case allow && existing == nil:
			f.conn.InsertRule(rule)
			changed = true
		case !allow && existing != nil:
			if err := f.conn.DelRule(existing); err != nil {
				return fmt.Errorf("delete app bypass rule: %w", err)
			}
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err := f.conn.Flush(); err != nil {
		return fmt.Errorf("flush app bypass rule: %w", err)
	}
	return nil
}

func (f *LinuxFirewall) reconcileFamilies() error {
	persist := f.persistKillSwitch.Load()
	wantV4 := f.tunnelReqV4.Load() || persist
	wantV6 := f.tunnelReqV6.Load() || persist

	if !wantV4 && f.blockedV4.Load() {
		f.releaseFamily(nftables.TableFamilyIPv4)
	}
	if !wantV6 && f.blockedV6.Load() {
		f.releaseFamily(nftables.TableFamilyIPv6)
	}

	tables := f.tablesToEnable(wantV4, wantV6)
	if len(tables) == 0 {
		return nil
	}
	// A new table's forward chain has no bridge rules yet: the next sync adds them to every
	// table, rather than skipping as the bridges are unchanged
	f.hairpin = nil

	if f.leftover {
		if err := f.takeOverLeftover(tables); err != nil {
			return fmt.Errorf("take over leftover kill switch: %w", err)
		}
		f.leftover = false
	}

	if err := f.cleanupLegacySharedTables(); err != nil {
		log.Error(tag, "cleanup legacy filter/nat jumps: %v", err)
	}

	polAccept := nftables.ChainPolicyAccept
	for _, table := range tables {
		t, err := createTableIfNotExist(f.conn, table.Proto, tableName)
		if err != nil {
			return fmt.Errorf("create %s table: %w", tableName, err)
		}
		table.Filter = t
		table.Nat = nil

		_, err = getOrCreateChain(f.conn, chainInfo{
			t, chainNameInput, nftables.ChainTypeFilter,
			nftables.ChainHookInput, nftables.ChainPriorityFilter, &polAccept,
		})
		if err != nil {
			return fmt.Errorf("create input chain: %w", err)
		}
		_, err = getOrCreateChain(f.conn, chainInfo{
			t, chainNameOutput, nftables.ChainTypeFilter,
			nftables.ChainHookOutput, nftables.ChainPriorityFilter, &polAccept,
		})
		if err != nil {
			return fmt.Errorf("create output chain: %w", err)
		}
		_, err = getOrCreateChain(f.conn, chainInfo{
			t, chainNameForward, nftables.ChainTypeFilter,
			nftables.ChainHookForward, nftables.ChainPriorityFilter, &polAccept,
		})
		if err != nil {
			return fmt.Errorf("create forward chain: %w", err)
		}
	}

	if err := f.conn.Flush(); err != nil {
		return fmt.Errorf("flush after chain creation: %w", err)
	}

	if err := f.addKillSwitchRules(tables); err != nil {
		return fmt.Errorf("add kill switch rules: %w", err)
	}

	for _, table := range tables {
		if table.Proto == nftables.TableFamilyIPv4 {
			f.blockedV4.Store(true)
		} else {
			f.blockedV6.Store(true)
		}
	}

	// Newly blocking tables need the local network accept rules too
	if len(f.allowedNets()) > 0 {
		f.removeLocalAddrRules()
		if err := f.applyLocalNets(); err != nil {
			return fmt.Errorf("allow local networks: %w", err)
		}
	}
	if err := f.applyProxyInbound(); err != nil {
		return fmt.Errorf("open proxy listeners: %w", err)
	}
	return nil
}

// SetProxyInbound opens a proxy tunnel's listeners to the local network. Nil removes them.
// They are kept while the kill switch is off and applied whenever it blocks.
func (f *LinuxFirewall) SetProxyInbound(handle int32, ports []firewall.InboundPort) error {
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
	return f.applyProxyInbound()
}

// applyProxyInbound replaces the proxy inbound rules on every blocking table. Input accepts
// local sources to the port and output accepts the replies, so nothing else gets through.
func (f *LinuxFirewall) applyProxyInbound() error {
	for _, r := range f.proxyInboundRules {
		if existing, _ := findRule(f.conn, r); existing != nil {
			f.conn.DelRule(existing)
		}
	}
	f.proxyInboundRules = nil
	ports := firewall.InboundPortList(f.proxyInbound)
	for _, table := range f.getTables() {
		if table.Filter == nil {
			continue
		}
		in, errIn := getChainFromTable(f.conn, table.Filter, chainNameInput)
		out, errOut := getChainFromTable(f.conn, table.Filter, chainNameOutput)
		if errIn != nil || errOut != nil {
			continue
		}
		for _, src := range firewall.LocalSources {
			if !prefixMatchesTable(src, table.Proto) {
				continue
			}
			for _, p := range ports {
				for _, r := range []*nftables.Rule{
					inboundPortRule(table.Filter, in, src, p, true),
					inboundPortRule(table.Filter, out, src, p, false),
				} {
					f.conn.InsertRule(r)
					f.proxyInboundRules = append(f.proxyInboundRules, r)
				}
			}
		}
	}
	if err := f.conn.Flush(); err != nil {
		return fmt.Errorf("flush proxy inbound rules: %w", err)
	}
	if len(ports) > 0 {
		log.Debug(tag, "Proxy listeners open to the local network: %v", ports)
	}
	return nil
}

// inboundPortRule accepts p from src on input, or its replies to src on output.
func inboundPortRule(table *nftables.Table, chain *nftables.Chain, src netip.Prefix, p firewall.InboundPort, input bool) *nftables.Rule {
	proto := byte(unix.IPPROTO_UDP)
	if p.Proto == "tcp" {
		proto = unix.IPPROTO_TCP
	}
	// the remote address is the source on input and the destination on output
	addrOffset, portOffset := uint32(16), uint32(0)
	if input {
		addrOffset, portOffset = 12, 2
	}
	addrLen := uint32(4)
	mask := maskOf(src)
	if src.Addr().Is6() {
		addrLen = 16
		addrOffset = 24
		if input {
			addrOffset = 8
		}
		mask = make([]byte, 16)
		bits := src.Bits()
		for i := 0; i < bits/8; i++ {
			mask[i] = 0xff
		}
		if bits%8 != 0 {
			mask[bits/8] = 0xff << (8 - uint(bits%8))
		}
	}
	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, p.Port)
	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: addrOffset, Len: addrLen},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: addrLen, Mask: mask, Xor: make([]byte, addrLen)},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: src.Masked().Addr().AsSlice()},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: portOffset, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: port},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

// releaseFamily removes just that family's DROP rules by re-resolving their
// real kernel-assigned handles via findRule right before deleting. A rule reference captured
// at add time can never be deleted directly, since AddRule/InsertRule never populate .Handle
// on the object they return
func (f *LinuxFirewall) releaseFamily(family nftables.TableFamily) {
	table := f.nft4
	if family == nftables.TableFamilyIPv6 {
		table = f.nft6
	}

	if table != nil && table.Filter != nil {
		if inputChain, err := getChainFromTable(f.conn, table.Filter, chainNameInput); err == nil {
			f.deleteMatchingRule(createDropRule(table.Filter, inputChain))
		} else {
			log.Error(tag, "Failed to get input chain releasing %v kill switch: %v", family, err)
		}
		if outputChain, err := getChainFromTable(f.conn, table.Filter, chainNameOutput); err == nil {
			f.deleteMatchingRule(createDropRule(table.Filter, outputChain))
		} else {
			log.Error(tag, "Failed to get output chain releasing %v kill switch: %v", family, err)
		}
		if fwdChain, err := getChainFromTable(f.conn, table.Filter, chainNameForward); err == nil {
			f.deleteMatchingRule(createDropRule(table.Filter, fwdChain))
		}
		if err := f.conn.Flush(); err != nil {
			log.Error(tag, "Flush after releasing %v kill switch: %v", family, err)
		}
	}

	if family == nftables.TableFamilyIPv4 {
		f.blockedV4.Store(false)
	} else {
		f.blockedV6.Store(false)
	}
}

func (f *LinuxFirewall) SetTunnelRequirement(v4, v6 bool) error {
	// Routers set it on every change, mostly to what it was
	changed := f.tunnelReqV4.Load() != v4 || f.tunnelReqV6.Load() != v6
	err := f.setTunnelRequirement(v4, v6)
	if changed {
		// The kill switch's pass set follows the requirement too, see SetTunnelScope
		firewall.NotifyChange()
	}
	return err
}

func (f *LinuxFirewall) setTunnelRequirement(v4, v6 bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.refreshKillSwitchNetworks()
	f.tunnelReqV4.Store(v4)
	f.tunnelReqV6.Store(v6)
	return f.reconcile()
}

func (f *LinuxFirewall) doSetIndependentLockdown(enabled bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.persistKillSwitch.Store(enabled)
	return f.reconcile()
}

// createHookRule creates a jump rule.
func createHookRule(table *nftables.Table, fromChain *nftables.Chain, toChainName string) *nftables.Rule {
	return &nftables.Rule{
		Table: table,
		Chain: fromChain,
		Exprs: []expr.Any{
			&expr.Counter{},
			&expr.Verdict{
				Kind:  expr.VerdictJump,
				Chain: toChainName,
			},
		},
	}
}

// addDropRule adds a table/chain's terminal DROP rule, guarding against duplicating it.
// AddRule never populates .Handle on the object it returns (the real kernel handle is only knowable by
// reading it back)
func (f *LinuxFirewall) addDropRule(table *nftables.Table, chain *nftables.Chain) error {
	rule := createDropRule(table, chain)
	existing, err := findRule(f.conn, rule)
	if err != nil {
		return fmt.Errorf("find drop rule: %w", err)
	}
	if existing == nil {
		f.conn.AddRule(rule)
	}
	return nil
}

// addKillSwitchRules adds bypass for fwmark and DROP at end (private helper). tables is
// the specific set being newly enabled, not necessarily every currently-enforced table.
func (f *LinuxFirewall) addKillSwitchRules(tables []*nftable) error {
	log.Debug(tag, "Adding kill switch rules...")

	for _, table := range tables {

		inputChain, err := getChainFromTable(f.conn, table.Filter, chainNameInput)
		if err != nil {
			return fmt.Errorf("get input chain: %w", err)
		}

		// allow loopback
		if err := f.addLoopbackRule(table.Filter, inputChain); err != nil {
			return err
		}

		// allow Established/Related traffic for reply
		if err := f.addEstablishedRule(table.Filter, inputChain); err != nil {
			return err
		}

		if err := f.addNDPAccept(table, inputChain); err != nil {
			return err
		}

		if err := f.addRulesOnce(dhcpRules(table, inputChain)); err != nil {
			return err
		}

		// drop everything else
		if err := f.addDropRule(table.Filter, inputChain); err != nil {
			return err
		}

		outputChain, err := getChainFromTable(f.conn, table.Filter, chainNameOutput)
		if err != nil {
			return fmt.Errorf("get output chain: %w", err)
		}

		// allow loopback on output
		if err := f.addLoopbackRule(table.Filter, outputChain); err != nil {
			return err
		}

		if err := f.addNDPAccept(table, outputChain); err != nil {
			return err
		}

		// allow the marked tunnel traffic and guard against duplicating this on a
		// release-then-re-enable cycle for the same family
		bypassRule := createFwmarkRule(table.Filter, outputChain, mark.LinuxBypassMarkNum)
		existingBypass, err := findRule(f.conn, bypassRule)
		if err != nil {
			return fmt.Errorf("find kill-switch fwmark bypass rule: %w", err)
		}
		if existingBypass == nil {
			f.conn.InsertRule(bypassRule)
		}

		// Peer hostname lookups, which proxy tunnels need too since they add no tunnel bypasses
		bootstrapRule := createFwmarkRule(table.Filter, outputChain, mark.LinuxBootstrapMarkNum)
		existingBootstrap, err := findRule(f.conn, bootstrapRule)
		if err != nil {
			return fmt.Errorf("find kill-switch bootstrap mark rule: %w", err)
		}
		if existingBootstrap == nil {
			f.conn.InsertRule(bootstrapRule)
		}

		if err := f.addRulesOnce(dhcpRules(table, outputChain)); err != nil {
			return err
		}
		if err := f.addRulesOnce([]*nftables.Rule{icmpErrorRule(table, outputChain)}); err != nil {
			return err
		}

		// drop everything else
		if err := f.addDropRule(table.Filter, outputChain); err != nil {
			return err
		}

		// Forwarded traffic passes only into and out of the tunnel (AddTunnelBypasses), within
		// one bridge (syncHairpin) and to what the accept rules allow (applyLocalNets).
		fwdChain, err := getChainFromTable(f.conn, table.Filter, chainNameForward)
		if err != nil {
			return fmt.Errorf("get forward chain: %w", err)
		}
		if err := f.addDropRule(table.Filter, fwdChain); err != nil {
			return err
		}
	}

	if err := f.conn.Flush(); err != nil {
		return fmt.Errorf("flush after adding kill switch: %w", err)
	}
	f.addWireGuardInbound(tables)
	log.Debug(tag, "Kill switch rules added.")
	return nil
}

// addTunnelInterfaceRule adds a rule to let our tun interface escape firewall
func (f *LinuxFirewall) addTunnelInterfaceRule(iface string, table *nftables.Table, chain *nftables.Chain) error {
	tunnelBypassRule := tunnelOifAcceptRule(table, chain, iface)
	existing, _ := findRule(f.conn, tunnelBypassRule)
	if existing == nil {
		f.conn.InsertRule(tunnelBypassRule)
	}
	return nil
}

// takeOverLeftover swaps the tables an earlier process left for this process's base
// ruleset in one netlink batch. The kernel commits a batch atomically, so traffic stays
// blocked through the swap. Rules are added in the order addKillSwitchRules uses, so its
// lookups find them afterwards.
func (f *LinuxFirewall) takeOverLeftover(tables []*nftable) error {
	for _, family := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		old, err := getTableIfExists(f.conn, family, tableName)
		if err != nil {
			return fmt.Errorf("get leftover table: %w", err)
		}
		if old != nil {
			f.conn.DelTable(old)
		}
	}

	polAccept := nftables.ChainPolicyAccept
	for _, table := range tables {
		t := f.conn.AddTable(&nftables.Table{Family: table.Proto, Name: tableName})
		in := f.conn.AddChain(&nftables.Chain{
			Name: chainNameInput, Table: t, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: &polAccept,
		})
		out := f.conn.AddChain(&nftables.Chain{
			Name: chainNameOutput, Table: t, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter, Policy: &polAccept,
		})

		f.conn.InsertRule(loopbackRule(t, in))
		f.conn.InsertRule(establishedRule(t, in))
		if table.Proto == nftables.TableFamilyIPv6 {
			f.conn.InsertRule(ndpRule(t, in))
		}
		for _, r := range dhcpRules(&nftable{Proto: table.Proto, Filter: t}, in) {
			f.conn.InsertRule(r)
		}
		f.conn.AddRule(createDropRule(t, in))

		f.conn.InsertRule(loopbackRule(t, out))
		if table.Proto == nftables.TableFamilyIPv6 {
			f.conn.InsertRule(ndpRule(t, out))
		}
		f.conn.InsertRule(createFwmarkRule(t, out, mark.LinuxBypassMarkNum))
		f.conn.InsertRule(createFwmarkRule(t, out, mark.LinuxBootstrapMarkNum))
		for _, r := range dhcpRules(&nftable{Proto: table.Proto, Filter: t}, out) {
			f.conn.InsertRule(r)
		}
		f.conn.InsertRule(icmpErrorRule(&nftable{Proto: table.Proto, Filter: t}, out))
		f.conn.AddRule(createDropRule(t, out))
		fwd := f.conn.AddChain(&nftables.Chain{
			Name: chainNameForward, Table: t, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &polAccept,
		})
		f.conn.AddRule(createDropRule(t, fwd))
	}

	if err := f.conn.Flush(); err != nil {
		return err
	}
	log.Debug(tag, "Took over kill switch tables left by a previous run")
	return nil
}

// addNDPAccept lets IPv6 neighbor discovery through an IPv6 table's chain. Without it the host
// can't find the link addresses of its gateway or neighbors once their cache entries expire, which
// breaks everything the kill switch lets out over native IPv6: peer endpoints, local networks and
// bypassed apps. NDP never leaves the link.
func (f *LinuxFirewall) addNDPAccept(table *nftable, chain *nftables.Chain) error {
	if table.Proto != nftables.TableFamilyIPv6 {
		return nil
	}
	rule := ndpRule(table.Filter, chain)
	existing, err := findRule(f.conn, rule)
	if err != nil {
		return fmt.Errorf("find NDP rule: %w", err)
	}
	if existing == nil {
		f.conn.InsertRule(rule)
	}
	return nil
}

// ndpRule accepts ICMPv6 router solicitation and advertisement, neighbor solicitation and
// advertisement, and redirect (types 133-137) with hop limit 255, which only a packet from the
// same link can carry (RFC 4861).
func ndpRule(table *nftables.Table, chain *nftables.Chain) *nftables.Rule {
	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_ICMPV6}},
			// Hop limit, byte 7 of the IPv6 header
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 7, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{255}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: []byte{133}, ToData: []byte{137}},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

func (f *LinuxFirewall) addLoopbackRule(table *nftables.Table, chain *nftables.Chain) error {
	loRule := loopbackRule(table, chain)
	existing, err := findRule(f.conn, loRule)
	if err != nil {
		return fmt.Errorf("find loopback rule: %w", err)
	}
	if existing == nil {
		f.conn.InsertRule(loRule)
	}
	return nil
}

func loopbackRule(table *nftables.Table, chain *nftables.Chain) *nftables.Rule {
	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{
				Key:      getIfKeyForChain(chain),
				Register: 1,
			},
			// Compare Register 1 to "lo"
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte("lo\x00"), // Null-terminated string
			},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

// Helper to determine if we should look at Input or Output interface
func getIfKeyForChain(chain *nftables.Chain) expr.MetaKey {
	if chain.Name == chainNameInput {
		return expr.MetaKeyIIFNAME
	}
	return expr.MetaKeyOIFNAME
}

func (f *LinuxFirewall) addEstablishedRule(table *nftables.Table, chain *nftables.Chain) error {
	rule := establishedRule(table, chain)
	existing, err := findRule(f.conn, rule)
	if err != nil {
		return fmt.Errorf("find established rule: %w", err)
	}
	if existing == nil {
		f.conn.InsertRule(rule)
	}
	return nil
}

func establishedRule(table *nftables.Table, chain *nftables.Chain) *nftables.Rule {
	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			// Load Connection Tracking State
			&expr.Ct{
				Key:      expr.CtKeySTATE,
				Register: 1,
			},
			// Bitwise check for Established (0x02) | Related (0x04) = 0x06
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           []byte{0x06, 0x00, 0x00, 0x00}, // Bits 1 and 2 (Est/Rel)
				Xor:            []byte{0x00, 0x00, 0x00, 0x00},
			},
			&expr.Cmp{
				Op:       expr.CmpOpNeq, // If result is NOT 0, it matched one of the bits
				Register: 1,
				Data:     []byte{0x00, 0x00, 0x00, 0x00},
			},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

// createDropRule creates a simple DROP rule with counter
func createDropRule(table *nftables.Table, chain *nftables.Chain) *nftables.Rule {
	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	}
}

// createRangeRule creates ACCEPT for dst IP in prefix/range (adapted for daddr).
func createRangeRule(
	table *nftables.Table,
	chain *nftables.Chain,
	rng netip.Prefix,
	decision expr.VerdictKind,
) (*nftables.Rule, error) {
	return rangeRule(table, chain, rng, decision, false)
}

// rangeRule matches the destination address in rng, or the source address with src.
func rangeRule(
	table *nftables.Table,
	chain *nftables.Chain,
	rng netip.Prefix,
	decision expr.VerdictKind,
	src bool,
) (*nftables.Rule, error) {
	var loadExpr expr.Any
	var maskLen uint32
	var mask []byte
	var xor []byte
	var err error

	if rng.Addr().Is4() {
		loadExpr, err = newLoadDaddrExpr(nftables.TableFamilyIPv4, 1)
		if err != nil {
			return nil, fmt.Errorf("newLoadDaddrExpr: %w", err)
		}
		if src {
			loadExpr.(*expr.Payload).Offset = 12
		}
		maskLen = 4
		mask = maskOf(rng)
		xor = []byte{0x00, 0x00, 0x00, 0x00}
	} else {
		loadExpr, err = newLoadDaddrExpr(nftables.TableFamilyIPv6, 1)
		if err != nil {
			return nil, fmt.Errorf("newLoadDaddrExpr: %w", err)
		}
		if src {
			loadExpr.(*expr.Payload).Offset = 8
		}
		maskLen = 16
		bits := rng.Bits()
		mask = make([]byte, 16)
		for i := 0; i < bits/8; i++ {
			mask[i] = 0xff
		}
		if bits%8 != 0 {
			mask[bits/8] = 0xff << (8 - uint(bits%8))
		}
		xor = make([]byte, 16)
	}

	netip := rng.Addr().AsSlice()
	rule := &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			loadExpr,
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            maskLen,
				Mask:           mask,
				Xor:            xor,
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     netip,
			},
			&expr.Counter{},
			&expr.Verdict{
				Kind: decision,
			},
		},
	}
	return rule, nil
}

// newLoadDaddrExpr loads destination addr into register.
func newLoadDaddrExpr(proto nftables.TableFamily, destReg uint32) (expr.Any, error) {
	switch proto {
	case nftables.TableFamilyIPv4:
		return &expr.Payload{
			DestRegister: destReg,
			Base:         expr.PayloadBaseNetworkHeader,
			Offset:       16, // IPv4 offset
			Len:          4,
		}, nil
	case nftables.TableFamilyIPv6:
		return &expr.Payload{
			DestRegister: destReg,
			Base:         expr.PayloadBaseNetworkHeader,
			Offset:       24, // IPv6 offset
			Len:          16,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported family %v", proto)
	}
}

// addWireGuardInbound lets peers reach our WireGuard sockets first, as when the server
// sends after an idle tunnel's conntrack entry expired. It runs in its own batch, so a
// kernel without the nftables socket match only loses this rule.
func (f *LinuxFirewall) addWireGuardInbound(tables []*nftable) {
	for _, table := range tables {
		inputChain, err := getChainFromTable(f.conn, table.Filter, chainNameInput)
		if err != nil {
			log.Error(tag, "Get input chain for WireGuard inbound: %v", err)
			continue
		}
		rule := wireGuardInboundRule(table.Filter, inputChain)
		existing, err := findRule(f.conn, rule)
		if err != nil {
			log.Error(tag, "Find WireGuard inbound rule: %v", err)
			continue
		}
		if existing == nil {
			f.conn.InsertRule(rule)
		}
	}
	if err := f.conn.Flush(); err != nil {
		log.Error(tag, "WireGuard inbound rule unavailable, peers can't reach an idle tunnel first: %v", err)
	}
}

// wireGuardInboundTag identifies wireGuardInboundRule, see findRule.
const wireGuardInboundTag = "wgtunnel:wg-inbound"

// wireGuardInboundRule accepts UDP delivered to a socket with the bypass mark, which only
// our WireGuard binds set. Other apps can't set a mark without CAP_NET_ADMIN.
func wireGuardInboundRule(table *nftables.Table, chain *nftables.Chain) *nftables.Rule {
	maskBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(maskBytes, mark.LinuxFwmarkMaskNum)

	markBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(markBytes, mark.LinuxBypassMarkNum)

	return &nftables.Rule{
		Table:    table,
		Chain:    chain,
		UserData: []byte(wireGuardInboundTag),
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
			&expr.Socket{Key: expr.SocketKeyMark, Register: 1},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           maskBytes,
				Xor:            []byte{0x00, 0x00, 0x00, 0x00},
			},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: markBytes},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

// createFwmarkRule generates a rule for a specific mark within our mask
func createFwmarkRule(table *nftables.Table, chain *nftables.Chain, markVal uint32) *nftables.Rule {
	maskBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(maskBytes, mark.LinuxFwmarkMaskNum)

	markBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(markBytes, markVal)

	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           maskBytes,
				Xor:            []byte{0x00, 0x00, 0x00, 0x00},
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     markBytes,
			},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	}
}

// maskOf returns CIDR mask bytes
func maskOf(pfx netip.Prefix) []byte {
	mask := make([]byte, 4)
	binary.BigEndian.PutUint32(mask, ^(uint32(0xffffffff) >> pfx.Bits()))
	return mask
}

// cleanupLegacySharedTables removes jumps/chains we used to install in the
// shared iptables-nft filter/nat tables. Never delete those tables.
func (f *LinuxFirewall) cleanupLegacySharedTables() error {
	families := []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6}
	for _, family := range families {
		filter, err := getTableIfExists(f.conn, family, legacyTableFilter)
		if err != nil {
			return err
		}
		if filter != nil {
			f.removeLegacyJump(filter, legacyChainInput, legacyJumpInput)
			f.removeLegacyJump(filter, legacyChainOutput, legacyJumpOutput)
			f.removeLegacyJump(filter, legacyChainForward, legacyJumpForward)
			_ = deleteChainIfExists(f.conn, filter, legacyJumpInput)
			_ = deleteChainIfExists(f.conn, filter, legacyJumpOutput)
			_ = deleteChainIfExists(f.conn, filter, legacyJumpForward)
		}
		nat, err := getTableIfExists(f.conn, family, legacyTableNat)
		if err != nil {
			return err
		}
		if nat != nil {
			f.removeLegacyJump(nat, legacyChainPostrouting, legacyJumpPostrouting)
			_ = deleteChainIfExists(f.conn, nat, legacyJumpPostrouting)
		}
	}
	return f.conn.Flush()
}

func (f *LinuxFirewall) removeLegacyJump(table *nftables.Table, fromChain, toChain string) {
	chain, err := getChainFromTable(f.conn, table, fromChain)
	if err != nil || chain == nil {
		return
	}
	_ = deleteHookRule(f.conn, table, chain, toChain)
}

// deleteHookRule deletes a specific jump rule if it exists
func deleteHookRule(conn *nftables.Conn, table *nftables.Table, fromChain *nftables.Chain, toChainName string) error {
	rule := createHookRule(table, fromChain, toChainName)
	existing, err := findRule(conn, rule)
	if err != nil || existing == nil {
		return err // Or nil if not found
	}
	conn.DelRule(existing)
	return nil
}

// The kill switch and local network changes, reported to firewall.OnChange after the lock is
// released. Turning the kill switch on is reported before the rules change as well, so per-app
// split tunneling cuts its bypassed connections first and none of them is open while the rules
// go in.
func (f *LinuxFirewall) SetIndependentLockdown(enabled bool) error {
	// A failed change goes back to the earlier state, so the app can show the kill switch as it
	// really is. Reapplying also clears rules a failed enable left part way. A failed disable
	// stays on.
	prev := f.persistKillSwitch.Load()
	if enabled {
		f.persistKillSwitch.Store(true)
		firewall.NotifyChange()
	}
	err := f.doSetIndependentLockdown(enabled)
	if err != nil && prev != enabled {
		if rerr := f.doSetIndependentLockdown(prev); rerr != nil {
			log.Error(tag, "restore kill switch state: %v", rerr)
		}
	}
	firewall.NotifyChange()
	return err
}

func (f *LinuxFirewall) AllowLocalNetworks(prefixes []netip.Prefix) error {
	err := f.doAllowLocalNetworks(prefixes)
	firewall.NotifyChange()
	return err
}

func (f *LinuxFirewall) RemoveLocalNetworks() error {
	err := f.doRemoveLocalNetworks()
	firewall.NotifyChange()
	return err
}

func (f *LinuxFirewall) Disable() error {
	err := f.doDisable()
	firewall.NotifyChange()
	return err
}
