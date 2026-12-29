// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build nstest && linux

package osfirewall

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// TestNSManyRanges checks that a long list of allowed ranges applies, and quickly: the forward
// chain once took a rule per pair of ranges, and a dozen ranges overflowed one netlink batch.
func TestNSManyRanges(t *testing.T) {
	fw, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Disable()
	var nets []netip.Prefix
	for i := 0; i < 200; i++ {
		nets = append(nets, netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/24", i)))
	}
	if err := fw.AllowLocalNetworks(nets); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := fw.SetIndependentLockdown(true); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("kill switch with %d ranges took %s", len(nets), took)
	}
	if err := fw.AllowLocalNetworks(nets[:len(nets)-1]); err != nil {
		t.Fatal(err)
	}
}
