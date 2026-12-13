package ddr

import (
	"context"
	"net/netip"
)

// Survey asks the resolvers for designations, for modes that do not use
// them. It returns the most preferred designated name, empty without one,
// and the resolvers that did not answer.
func Survey(ctx context.Context, resolvers []Resolver) (designated string, unreachable []netip.Addr) {
	type answer struct {
		found []Designation
		err   error
	}
	answers := make([]answer, len(resolvers))
	done := make(chan struct{}, len(resolvers))
	for i, r := range resolvers {
		go func() {
			found, _, err := discover(ctx, r.Plain, r.Addr)
			answers[i] = answer{found, err}
			done <- struct{}{}
		}()
	}
	for range resolvers {
		<-done
	}
	for i, a := range answers {
		switch {
		case a.err != nil:
			unreachable = append(unreachable, resolvers[i].Addr)
		case designated == "" && len(a.found) > 0:
			designated = a.found[0].Target
		}
	}
	return designated, unreachable
}
