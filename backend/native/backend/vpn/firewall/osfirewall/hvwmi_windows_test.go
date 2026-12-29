package osfirewall

import "testing"

// The state rule's display name gives back the creator setting it recorded, which is restored
// when the guest block is released.
func TestStateDisplayRoundTrip(t *testing.T) {
	for _, orig := range []vmSetting{
		{outbound: hvNotConfigured, enabled: gpoNotConfigured},
		{outbound: hvAllow, enabled: gpoTrue},
		{outbound: hvBlock, enabled: gpoNotConfigured},
	} {
		if got := parseOrig(stateDisplay(orig)); got != orig {
			t.Errorf("%q read back as %+v, want %+v", stateDisplay(orig), got, orig)
		}
	}
	// A name with nothing to read leaves the creator not configured
	if got := parseOrig("WG Tunnel guest state"); got != (vmSetting{outbound: hvNotConfigured, enabled: gpoNotConfigured}) {
		t.Errorf("empty state read back as %+v", got)
	}
}
