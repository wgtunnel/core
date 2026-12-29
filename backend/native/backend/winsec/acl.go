// Copyright (c) 2026 Zane Schepke / WG Tunnel

package winsec

import (
	"fmt"
	"strings"
)

// ACE is one entry of a file's DACL.
type ACE struct {
	Allow     bool
	Inherited bool
	Flags     uint8
	Mask      uint32
	SID       string
}

// FormatDACL renders a DACL one entry per line: "A|D <flags hex> <mask hex> <sid>", an
// "I" after the type for an inherited entry.
func FormatDACL(entries []ACE) string {
	var b strings.Builder
	for _, e := range entries {
		t := "D"
		if e.Allow {
			t = "A"
		}
		if e.Inherited {
			t += "I"
		}
		fmt.Fprintf(&b, "%s\t0x%x\t0x%x\t%s\n", t, e.Flags, e.Mask, e.SID)
	}
	return b.String()
}
