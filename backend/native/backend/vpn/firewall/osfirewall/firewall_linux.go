// Copyright (c) 2026 Zane Schepke / WG Tunnel
//
// Portions of this file are derived from Tailscale
// Copyright (c) Tailscale Inc & contributors
// Licensed under the BSD 3-Clause License
// See NOTICE and LICENSES/BSD-3-Clause.txt in the project root

//go:build linux && !android

package osfirewall

import (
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

	localAddrRules []*nftables.Rule            // For tracking AllowedLocalNetworks rules
	localNets      []netip.Prefix              // allowed local networks, applied whenever blocking
	tunnelExcepts  []netip.Prefix              // the active tunnel's DisallowedIPs, applied with localNets
	tunnelRules    map[string][]*nftables.Rule // For tracking iface tunnel bypass rules

	proxyInbound      map[int32][]firewall.InboundPort // proxy listeners open to the local network
	proxyInboundRules []*nftables.Rule

	// tables an earlier process left, until taken over or removed
	leftover bool
}

func (f *LinuxFirewall) IsPersistent() bool {
	return f.persistKillSwitch.Load()
}

func (f *LinuxFirewall) SetPersist(enabled bool) {
	f.persistKillSwitch.Store(enabled)
}

func New() (firewall.Firewall, error) {
	useInstanceNames()
	conn, err := nftables.New()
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
		inputChain, _ := getChainFromTable(f.conn, table.Filter, chainNameInput)
		if err != nil {
			return fmt.Errorf("get output chain: %w", err)
		}

		// allow input for DNS boostrap
		stateRule := &nftables.Rule{
			Table: table.Filter,
			Chain: inputChain,
			Exprs: []expr.Any{
				&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
				&expr.Bitwise{
					SourceRegister: 1,
					DestRegister:   1,
					Len:            4,
					Mask:           []byte{0x06, 0x00, 0x00, 0x00}, // ESTABLISHED (2) | RELATED (4)
					Xor:            []byte{0x00, 0x00, 0x00, 0x00},
				},
				&expr.Cmp{
					Op:       expr.CmpOpNeq,
					Register: 1,
					Data:     []byte{0x00, 0x00, 0x00, 0x00},
				},
				&expr.Counter{},
				&expr.Verdict{Kind: expr.VerdictAccept},
			},
		}
		f.conn.InsertRule(stateRule)
		newRules = append(newRules, stateRule)

		// add tunnel interface bypass rule
		tunnelBypassRule := tunnelOifAcceptRule(table.Filter, outputChain, iface)
		existing, _ := findRule(f.conn, tunnelBypassRule)
		if existing == nil {
			f.conn.InsertRule(tunnelBypassRule)
			newRules = append(newRules, tunnelBypassRule)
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

func (f *LinuxFirewall) Disable() error {
	f.mu.Lock()
	defer f.mu.Unlock()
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
	f.tunnelExcepts = nil

	log.Debug(tag, "Firewall cleaned up and kill switch disabled")
	return nil
}

func (f *LinuxFirewall) AllowLocalNetworks(prefixes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.localNets = append([]netip.Prefix(nil), prefixes...)
	f.removeLocalAddrRules()
	if !f.IsEnabled() {
		// Applied by reconcile once blocking starts
		return nil
	}
	return f.applyLocalNets()
}

func (f *LinuxFirewall) SetTunnelExceptions(prefixes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tunnelExcepts = append([]netip.Prefix(nil), prefixes...)
	f.removeLocalAddrRules()
	if !f.IsEnabled() {
		return nil
	}
	return f.applyLocalNets()
}

func (f *LinuxFirewall) allowedNets() []netip.Prefix {
	return append(append([]netip.Prefix(nil), f.localNets...), f.tunnelExcepts...)
}

// applyLocalNets adds accept rules for localNets and the tunnel's exceptions on every blocking
// table.
func (f *LinuxFirewall) applyLocalNets() error {
	prefixes := f.allowedNets()
	if len(prefixes) == 0 {
		return nil
	}

	// Accept on input and output, before the terminal drop. A prefix only goes
	// on the table of its own family. The kernel accepts the other family's
	// payload compare, but that compare does not match the addresses.
	for _, table := range f.getTables() {
		for _, chainName := range []string{chainNameInput, chainNameOutput} {
			chain, err := getChainFromTable(f.conn, table.Filter, chainName)
			if err != nil {
				return fmt.Errorf("get %s chain: %w", chainName, err)
			}

			dropTemplate := createDropRule(table.Filter, chain)
			existingDrop, err := findRule(f.conn, dropTemplate)
			if err != nil {
				return fmt.Errorf("find drop rule: %w", err)
			}
			if existingDrop != nil {
				f.conn.DelRule(existingDrop)
			}

			for _, prefix := range prefixes {
				if !prefixMatchesTable(prefix, table.Proto) {
					continue
				}
				if prefix.Addr().Is6() && !f.v6Available {
					continue
				}
				rule, err := createRangeRule(table.Filter, chain, prefix, expr.VerdictAccept)
				if err != nil {
					return fmt.Errorf("create bypass rule for %v: %w", prefix, err)
				}
				existing, _ := findRule(f.conn, rule)
				if existing == nil {
					f.conn.AddRule(rule)
					f.localAddrRules = append(f.localAddrRules, rule)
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

func (f *LinuxFirewall) RemoveLocalNetworks() error {
	f.mu.Lock()
	defer f.mu.Unlock()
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
	for _, rule := range f.localAddrRules {
		f.deleteMatchingRule(rule)
	}
	f.localAddrRules = nil
	if err := f.conn.Flush(); err != nil {
		log.Error(tag, "Flush after removing local addr rules: %v", err)
	}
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
	for _, r := range rules {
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
			return r, nil
		}
	}
	return nil, nil
}

// reconcile brings actual nftables enforcement in line with the active tunnel and kill switch requirements
func (f *LinuxFirewall) reconcile() error {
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
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tunnelReqV4.Store(v4)
	f.tunnelReqV6.Store(v6)
	return f.reconcile()
}

func (f *LinuxFirewall) SetIndependentLockdown(enabled bool) error {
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

		if err := f.addVirtIfaceAccept(table.Filter, inputChain); err != nil {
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

		if err := f.addVirtIfaceAccept(table.Filter, outputChain); err != nil {
			return err
		}

		// drop everything else
		if err := f.addDropRule(table.Filter, outputChain); err != nil {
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

func (f *LinuxFirewall) addVirtIfaceAccept(table *nftables.Table, chain *nftables.Chain) error {
	for _, rule := range virtIfaceAcceptRules(table, chain) {
		// A prior enable of this family may not have been fully undone by releaseFamily
		// (which only removes the DROP rules), so guard against re-adding a duplicate on
		// a later re-enable.
		existing, err := findRule(f.conn, rule)
		if err != nil {
			return fmt.Errorf("find virt iface accept rule: %w", err)
		}
		if existing == nil {
			f.conn.InsertRule(rule)
		}
	}
	return nil
}

func virtIfaceAcceptRules(table *nftables.Table, chain *nftables.Chain) []*nftables.Rule {
	key := getIfKeyForChain(chain)
	var rules []*nftables.Rule
	for _, pfx := range []string{"docker", "virbr", "veth", "br-", "lxc", "cni-", "podman", "flannel"} {
		rules = append(rules, &nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: key, Register: 1},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte(pfx),
				},
				&expr.Counter{},
				&expr.Verdict{Kind: expr.VerdictAccept},
			},
		})
	}
	return rules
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
		for _, r := range virtIfaceAcceptRules(t, in) {
			f.conn.InsertRule(r)
		}
		f.conn.AddRule(createDropRule(t, in))

		f.conn.InsertRule(loopbackRule(t, out))
		f.conn.InsertRule(createFwmarkRule(t, out, mark.LinuxBypassMarkNum))
		f.conn.InsertRule(createFwmarkRule(t, out, mark.LinuxBootstrapMarkNum))
		for _, r := range virtIfaceAcceptRules(t, out) {
			f.conn.InsertRule(r)
		}
		f.conn.AddRule(createDropRule(t, out))
	}

	if err := f.conn.Flush(); err != nil {
		return err
	}
	log.Debug(tag, "Took over kill switch tables left by a previous run")
	return nil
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
		maskLen = 4
		mask = maskOf(rng)
		xor = []byte{0x00, 0x00, 0x00, 0x00}
	} else {
		loadExpr, err = newLoadDaddrExpr(nftables.TableFamilyIPv6, 1)
		if err != nil {
			return nil, fmt.Errorf("newLoadDaddrExpr: %w", err)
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

// wireGuardInboundRule accepts UDP delivered to a socket with the bypass mark, which only
// our WireGuard binds set. Other apps can't set a mark without CAP_NET_ADMIN.
func wireGuardInboundRule(table *nftables.Table, chain *nftables.Chain) *nftables.Rule {
	maskBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(maskBytes, mark.LinuxFwmarkMaskNum)

	markBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(markBytes, mark.LinuxBypassMarkNum)

	return &nftables.Rule{
		Table: table,
		Chain: chain,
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
