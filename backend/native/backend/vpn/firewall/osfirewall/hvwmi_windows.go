// Copyright (c) 2026 Zane Schepke / WG Tunnel

package osfirewall

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// The Hyper-V firewall through WMI, the provider behind the NetSecurity cmdlets, in the
// persistent store (what the cmdlets write by default).

const (
	hvNamespace    = `root\StandardCimv2`
	hvRuleClass    = "MSFT_NetFirewallHyperVRule"
	hvSettingClass = "MSFT_NetFirewallHyperVVMSetting"
	hvTimeout      = 60 * time.Second

	hvOutbound      = 2
	hvNotConfigured = 0
	hvAllow         = 2
	hvBlock         = 4
	hvEnabled       = 1
	hvDisabled      = 2

	// GpoBoolean, the creator setting's Enabled
	gpoTrue          = 1
	gpoNotConfigured = 2

	// wbemFlagReturnImmediately | wbemFlagForwardOnly
	wbemQueryFlags = 0x30
)

type hvConn struct {
	svc *ole.IDispatch
	ctx *ole.IDispatch
}

// hvSlot lets one WMI call run at a time, see withHyperV.
var hvSlot = make(chan struct{}, 1)

// withHyperV runs fn with a WMI connection on a thread of its own. The thread stays locked, so it
// exits with the goroutine and no COM state is left on a thread Go reuses. One call at a time, the
// timed-out ones included: a call given up on keeps running, and must finish before the next
// starts, or a late apply could block guests after a release. A call that finds another still
// running fails at once rather than queue, so a hung call doesn't pile up threads or hold the
// firewall's lock longer; the caller tries again on the next change, and guests stay as the hung
// call leaves them (blocked, if it was blocking them).
func withHyperV(fn func(c *hvConn) error) error {
	select {
	case hvSlot <- struct{}{}:
	default:
		// Not waited for: callers hold the firewall's lock, which deciding flows needs too
		return errors.New("an earlier WMI call is still running")
	}
	errc := make(chan error, 1)
	go func() {
		defer func() { <-hvSlot }()
		runtime.LockOSThread()
		errc <- runHyperV(fn)
	}()
	select {
	case err := <-errc:
		return err
	case <-time.After(hvTimeout):
		return errors.New("WMI call timed out")
	}
}

func runHyperV(fn func(c *hvConn) error) error {
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		return fmt.Errorf("COM init: %w", err)
	}
	defer ole.CoUninitialize()

	svc, err := dispatch("WbemScripting.SWbemLocator", func(loc *ole.IDispatch) (*ole.VARIANT, error) {
		return oleutil.CallMethod(loc, "ConnectServer", ".", hvNamespace)
	})
	if err != nil {
		return fmt.Errorf("connect to %s: %w", hvNamespace, err)
	}
	defer svc.Release()

	ctx, err := dispatch("WbemScripting.SWbemNamedValueSet", nil)
	if err != nil {
		return fmt.Errorf("WMI context: %w", err)
	}
	defer ctx.Release()
	if v, err := oleutil.CallMethod(ctx, "Add", "PolicyStore", "PersistentStore"); err != nil {
		return fmt.Errorf("WMI context: %w", err)
	} else {
		v.Clear()
	}
	return fn(&hvConn{svc: svc, ctx: ctx})
}

// dispatch creates a COM object and, with then, returns what then gives back instead.
func dispatch(progID string, then func(*ole.IDispatch) (*ole.VARIANT, error)) (*ole.IDispatch, error) {
	unk, err := oleutil.CreateObject(progID)
	if err != nil {
		return nil, err
	}
	defer unk.Release()
	d, err := unk.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return nil, err
	}
	if then == nil {
		return d, nil
	}
	defer d.Release()
	v, err := then(d)
	if err != nil {
		return nil, err
	}
	out := v.ToIDispatch()
	if out == nil {
		v.Clear()
		return nil, errors.New("no object returned")
	}
	return out, nil
}

// each calls f for every instance of class. The object is only valid during the call.
func (c *hvConn) each(class string, f func(obj *ole.IDispatch) error) error {
	res, err := oleutil.CallMethod(c.svc, "ExecQuery", "SELECT * FROM "+class, "WQL", wbemQueryFlags, c.ctx)
	if err != nil {
		return fmt.Errorf("query %s: %w", class, err)
	}
	defer res.Clear()
	return oleutil.ForEach(res.ToIDispatch(), func(v *ole.VARIANT) error {
		defer v.Clear()
		return f(v.ToIDispatch())
	})
}

func prop(obj *ole.IDispatch, name string) string {
	v, err := oleutil.GetProperty(obj, name)
	if err != nil {
		return ""
	}
	defer v.Clear()
	if v.VT == ole.VT_NULL || v.VT == ole.VT_EMPTY {
		return ""
	}
	return fmt.Sprint(v.Value())
}

type hvRule struct {
	name    string
	display string
}

// rules lists the Hyper-V rules whose name starts with prefix, case ignored.
func (c *hvConn) rules(prefix string) ([]hvRule, error) {
	var out []hvRule
	p := strings.ToLower(prefix)
	err := c.each(hvRuleClass, func(obj *ole.IDispatch) error {
		id := prop(obj, "InstanceID")
		if strings.HasPrefix(strings.ToLower(id), p) {
			out = append(out, hvRule{name: id, display: prop(obj, "ElementName")})
		}
		return nil
	})
	return out, err
}

// deleteRules removes the rules named in names, case ignored.
func (c *hvConn) deleteRules(names []string) error {
	if len(names) == 0 {
		return nil
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[strings.ToLower(n)] = true
	}
	return c.each(hvRuleClass, func(obj *ole.IDispatch) error {
		if !want[strings.ToLower(prop(obj, "InstanceID"))] {
			return nil
		}
		v, err := oleutil.CallMethod(obj, "Delete_", 0, c.ctx)
		if err != nil {
			return fmt.Errorf("delete Hyper-V rule: %w", err)
		}
		v.Clear()
		return nil
	})
}

func (c *hvConn) spawn(class string) (*ole.IDispatch, error) {
	cls, err := oleutil.CallMethod(c.svc, "Get", class, 0, c.ctx)
	if err != nil {
		return nil, fmt.Errorf("get class %s: %w", class, err)
	}
	defer cls.Clear()
	inst, err := oleutil.CallMethod(cls.ToIDispatch(), "SpawnInstance_", 0)
	if err != nil {
		return nil, fmt.Errorf("spawn %s: %w", class, err)
	}
	return inst.ToIDispatch(), nil
}

func put(obj *ole.IDispatch, props [][2]any) error {
	for _, p := range props {
		v, err := oleutil.PutProperty(obj, p[0].(string), p[1])
		if err != nil {
			return fmt.Errorf("set %s: %w", p[0], err)
		}
		v.Clear()
	}
	return nil
}

func (c *hvConn) save(obj *ole.IDispatch) error {
	v, err := oleutil.CallMethod(obj, "Put_", 0, c.ctx)
	if err != nil {
		return err
	}
	v.Clear()
	return nil
}

// addRule adds an outbound rule for creator. Without addresses it matches any.
func (c *hvConn) addRule(name, display, creator string, action int, enabled bool, addrs []string) error {
	obj, err := c.spawn(hvRuleClass)
	if err != nil {
		return err
	}
	defer obj.Release()
	en := hvDisabled
	if enabled {
		en = hvEnabled
	}
	props := [][2]any{
		{"InstanceID", name},
		{"ElementName", display},
		{"Direction", uint16(hvOutbound)},
		{"Action", uint16(action)},
		{"Enabled", uint16(en)},
		{"VMCreatorId", creator},
	}
	if len(addrs) > 0 {
		props = append(props, [2]any{"RemoteAddresses", addrs})
	}
	if err := put(obj, props); err != nil {
		return err
	}
	if err := c.save(obj); err != nil {
		return fmt.Errorf("add Hyper-V rule %s: %w", name, err)
	}
	return nil
}

// vmSetting is the part of a creator's setting the guest block changes. Enabled is forced on
// while blocking: left NotConfigured it follows the host's Defender profiles, and with those off
// (a third-party firewall, or turned off by hand) the default action isn't enforced.
type vmSetting struct {
	outbound int
	enabled  int
}

// setting is creator's setting in the persistent store, NotConfigured when it has none.
func (c *hvConn) setting(creator string) (vmSetting, error) {
	out := vmSetting{outbound: hvNotConfigured, enabled: gpoNotConfigured}
	err := c.each(hvSettingClass, func(obj *ole.IDispatch) error {
		if strings.EqualFold(prop(obj, "Name"), creator) {
			if n, err := strconv.Atoi(prop(obj, "DefaultOutboundAction")); err == nil {
				out.outbound = n
			}
			if n, err := strconv.Atoi(prop(obj, "Enabled")); err == nil {
				out.enabled = n
			}
		}
		return nil
	})
	return out, err
}

func (c *hvConn) setSetting(creator string, v vmSetting) error {
	props := [][2]any{{"DefaultOutboundAction", uint16(v.outbound)}, {"Enabled", uint16(v.enabled)}}
	var found bool
	err := c.each(hvSettingClass, func(obj *ole.IDispatch) error {
		if found || !strings.EqualFold(prop(obj, "Name"), creator) {
			return nil
		}
		found = true
		if err := put(obj, props); err != nil {
			return err
		}
		return c.save(obj)
	})
	if err != nil || found {
		return err
	}
	obj, err := c.spawn(hvSettingClass)
	if err != nil {
		return err
	}
	defer obj.Release()
	if err := put(obj, append([][2]any{{"Name", creator}}, props...)); err != nil {
		return err
	}
	return c.save(obj)
}

// The state rule is disabled and only records, in its display name, the creator's setting from
// before any instance blocked it. The rule store rejects '|' in names.
func stateDisplay(orig vmSetting) string {
	return fmt.Sprintf("WG Tunnel guest state, default %d enabled %d", orig.outbound, orig.enabled)
}

// parseOrig reads stateDisplay back.
func parseOrig(display string) vmSetting {
	out := vmSetting{outbound: hvNotConfigured, enabled: gpoNotConfigured}
	f := strings.Fields(display)
	for i := 0; i+1 < len(f); i++ {
		n, err := strconv.Atoi(f[i+1])
		if err != nil {
			continue
		}
		switch f[i] {
		case "default":
			out.outbound = n
		case "enabled":
			out.enabled = n
		}
	}
	return out
}

// otherStates lists the state rules any instance keeps for creator tag t.
func otherStates(all []hvRule, t string) []hvRule {
	suffix := strings.ToLower("-state-" + t)
	var out []hvRule
	for _, r := range all {
		if strings.HasSuffix(strings.ToLower(r.name), suffix) {
			out = append(out, r)
		}
	}
	return out
}

// applyGuests blocks each creator's guests outside addrs: the state rule first, then the
// default, then the new allow rule before the old ones go, so nothing opens in between.
func applyGuests(creators, addrs []string) error {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	gen := hex.EncodeToString(b)
	prefix := guestRulePrefix()
	return withHyperV(func(c *hvConn) error {
		all, err := c.rules("wgtunnel-guest-")
		if err != nil {
			return err
		}
		for _, cr := range creators {
			t := strings.Trim(cr, "{}")
			state := prefix + "state-" + t
			states := otherStates(all, t)
			mine := false
			for _, s := range states {
				mine = mine || strings.EqualFold(s.name, state)
			}
			if !mine {
				var orig vmSetting
				if len(states) > 0 {
					orig = parseOrig(states[0].display)
				} else if orig, err = c.setting(cr); err != nil {
					return err
				}
				if err := c.addRule(state, stateDisplay(orig), cr, hvBlock, false, nil); err != nil {
					return err
				}
			}
			if err := c.setSetting(cr, vmSetting{outbound: hvBlock, enabled: gpoTrue}); err != nil {
				return fmt.Errorf("block %s: %w", cr, err)
			}
			allowPrefix := strings.ToLower(prefix + "allow-" + t + "-")
			keep := prefix + "allow-" + t + "-" + gen
			if len(addrs) > 0 {
				if err := c.addRule(keep, "WG Tunnel guest allow", cr, hvAllow, true, addrs); err != nil {
					return err
				}
			}
			var old []string
			for _, r := range all {
				if strings.HasPrefix(strings.ToLower(r.name), allowPrefix) {
					old = append(old, r.name)
				}
			}
			if err := c.deleteRules(old); err != nil {
				return err
			}
		}
		return nil
	})
}

// releaseGuests removes this instance's rules and restores each creator's default, unless
// another instance still blocks it.
func releaseGuests(creators []string) error {
	prefix := guestRulePrefix()
	return withHyperV(func(c *hvConn) error {
		all, err := c.rules("wgtunnel-guest-")
		if err != nil {
			return err
		}
		for _, cr := range creators {
			t := strings.Trim(cr, "{}")
			state := strings.ToLower(prefix + "state-" + t)
			allowPrefix := strings.ToLower(prefix + "allow-" + t + "-")
			var ours []string
			orig, had, others := vmSetting{outbound: hvNotConfigured, enabled: gpoNotConfigured}, false, 0
			for _, r := range all {
				n := strings.ToLower(r.name)
				switch {
				case n == state:
					ours = append(ours, r.name)
					orig, had = parseOrig(r.display), true
				case strings.HasPrefix(n, allowPrefix):
					ours = append(ours, r.name)
				}
			}
			others = len(otherStates(all, t))
			if had {
				others--
			}
			// Restored before the state rule goes, as it's the only record of the setting: a
			// failed restore leaves it for the retry
			if had && others == 0 {
				if err := c.setSetting(cr, orig); err != nil {
					return fmt.Errorf("restore %s: %w", cr, err)
				}
			}
			if err := c.deleteRules(ours); err != nil {
				return err
			}
		}
		return nil
	})
}
