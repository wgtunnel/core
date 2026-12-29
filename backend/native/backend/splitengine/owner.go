package splitengine

import (
	"errors"
	"net/netip"
	"time"
)

// Owner is the process a flow's socket belongs to.
type Owner struct {
	PID int
	UID uint32
	Exe string
}

// LookupStats counts owner lookups and their time.
type LookupStats struct {
	Lookups, Failures, ProcScans int64
	Total, Max                   time.Duration
}

var errNotFound = errors.New("owner not found")

func netipMapped(a netip.Addr) netip.Addr {
	if a.Is4() {
		return netip.AddrFrom16(a.As16())
	}
	return a
}
