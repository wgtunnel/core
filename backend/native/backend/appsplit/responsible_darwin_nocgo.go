//go:build darwin && !cgo

package appsplit

// responsiblePID needs cgo; without it a helper is matched only by its own process line.
func responsiblePID(int) int { return 0 }
