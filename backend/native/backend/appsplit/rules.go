// Package appsplit enforces desktop per-app split tunneling rules host-wide, through the
// splitengine each VPN tunnel's TUN runs behind.
package appsplit

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/wgtunnel/backend/log"
)

const tag = "AppSplit"

type Mode string

const (
	// ModeNone splits nothing: only Block applies
	ModeNone    Mode = ""
	ModeInclude Mode = "include"
	ModeExclude Mode = "exclude"
)

// App identity kinds. Kinds this build doesn't know are skipped, so an older daemon
// still enforces what it understands from a newer client.
const (
	KindExecutable = "exe"
	KindDesktop    = "desktop"
	KindFlatpak    = "flatpak"
	KindSnap       = "snap"
)

type App struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Rules are what the host enforces. Apps follow Mode; Block apps reach nothing, with or
// without a split. Traffic whose app can't be told always tunnels.
type Rules struct {
	Mode  Mode  `json:"mode"`
	Apps  []App `json:"apps"`
	Block []App `json:"block,omitempty"`
}

// Parse decodes and validates rules. Empty input means no rules (nil, nil).
func Parse(raw string) (*Rules, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var r Rules
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return nil, fmt.Errorf("app split: %w", err)
	}
	switch r.Mode {
	case ModeInclude, ModeExclude:
	case ModeNone:
		if len(r.Apps) > 0 {
			return nil, fmt.Errorf("app split: apps without a mode")
		}
	default:
		return nil, fmt.Errorf("app split: invalid mode %q", r.Mode)
	}
	r.Apps = cleanApps(r.Apps)
	r.Block = cleanApps(r.Block)
	if r.Mode == ModeInclude && len(r.Apps) == 0 {
		// Nothing this host can match: include would bypass every app, so everything tunnels
		// instead, the fail-closed side. The block list still applies.
		log.Error(tag, "include list has no app this host can match: tunneling every app")
		r.Mode = ModeNone
	}
	return &r, nil
}

// cleanApps drops entries this build can't use and duplicates.
func cleanApps(in []App) []App {
	apps := make([]App, 0, len(in))
	seen := make(map[App]struct{}, len(in))
	for _, a := range in {
		a.Value = strings.TrimSpace(a.Value)
		if !validApp(a) {
			continue
		}
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		apps = append(apps, a)
	}
	return apps
}

func validApp(a App) bool {
	if !kindSupported(a.Kind) {
		return false
	}
	switch a.Kind {
	case KindExecutable:
		// Never the root or a drive, which holds every program
		root := strings.TrimRight(a.Value, `/\`)
		return filepath.IsAbs(a.Value) && root != "" && filepath.VolumeName(root) != root
	case KindDesktop, KindFlatpak, KindSnap:
		return a.Value != "" && !strings.ContainsAny(a.Value, "/\x00")
	default:
		return false
	}
}
