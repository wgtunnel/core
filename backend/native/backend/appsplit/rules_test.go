package appsplit

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

// abs is an absolute path on this OS for a Unix one: Windows paths need a drive.
func abs(p string) string {
	if runtime.GOOS == "windows" {
		return `C:` + strings.ReplaceAll(p, "/", `\`)
	}
	return p
}

// q quotes a value for JSON.
func q(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestParseEmptyClears(t *testing.T) {
	r, err := Parse("  ")
	if err != nil || r != nil {
		t.Fatalf("got %v, %v", r, err)
	}
}

func TestParseRejectsBadMode(t *testing.T) {
	if _, err := Parse(`{"mode":"both","apps":[]}`); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseFiltersAndDedupes(t *testing.T) {
	r, err := Parse(`{"mode":"exclude","apps":[
		{"kind":"exe","value":` + q(abs("/usr/bin/firefox")) + `},
		{"kind":"exe","value":` + q(" "+abs("/usr/bin/firefox")+" ") + `},
		{"kind":"exe","value":"relative/bin"},
		{"kind":"flatpak","value":"io.mpv.Mpv"},
		{"kind":"snap","value":"bad/name"},
		{"kind":"bundle","value":"com.apple.Safari"},
		{"kind":"desktop","value":""}
	]}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []App{{KindExecutable, abs("/usr/bin/firefox")}}
	if kindSupported(KindFlatpak) {
		want = append(want, App{KindFlatpak, "io.mpv.Mpv"})
	}
	if len(r.Apps) != len(want) {
		t.Fatalf("apps = %v", r.Apps)
	}
	for i := range want {
		if r.Apps[i] != want[i] {
			t.Fatalf("apps[%d] = %v, want %v", i, r.Apps[i], want[i])
		}
	}
	if r.Mode != ModeExclude {
		t.Fatalf("rules = %+v", r)
	}
}

// An include list this host can match nothing of would bypass every app: everything tunnels.
func TestParseIncludeWithNothingMatchable(t *testing.T) {
	r, err := Parse(`{"mode":"include","apps":[{"kind":"newkind","value":"x"}],
		"block":[{"kind":"exe","value":` + q(abs("/usr/bin/telemetry")) + `}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode != ModeNone || len(r.Apps) != 0 || len(r.Block) != 1 {
		t.Fatalf("rules = %+v, want no split with the block list kept", r)
	}
	if !kindSupported(KindFlatpak) {
		r, _ = Parse(`{"mode":"include","apps":[{"kind":"flatpak","value":"io.mpv.Mpv"}]}`)
		if r.Mode != ModeNone {
			t.Fatalf("a kind this OS can't match left include on: %+v", r)
		}
	}
}

func TestParseBlockOnly(t *testing.T) {
	r, err := Parse(`{"block":[{"kind":"exe","value":` + q(abs("/usr/bin/telemetry")) + `},{"kind":"exe","value":"rel"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode != ModeNone || len(r.Block) != 1 || r.Block[0].Value != abs("/usr/bin/telemetry") {
		t.Fatalf("rules = %+v", r)
	}
	if _, err := Parse(`{"apps":[{"kind":"exe","value":"/usr/bin/a"}]}`); err == nil {
		t.Fatal("apps without a mode accepted")
	}
	// What the Kotlin client sends for block-only rules: it encodes defaults, so a null mode
	r, err = Parse(`{"mode":null,"apps":[],"block":[{"kind":"exe","value":` + q(abs("/opt/tools/x")) + `}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode != ModeNone || len(r.Block) != 1 {
		t.Fatalf("rules = %+v", r)
	}
}

// The root folder or a drive holds every program: listed, it would send every app the same way.
func TestParseDropsRootFolders(t *testing.T) {
	roots := []string{"/", "//"}
	if runtime.GOOS == "windows" {
		roots = append(roots, `C:\`, `c:/`, `C:\\`)
	}
	apps := ""
	for _, r := range roots {
		apps += `{"kind":"exe","value":` + q(r) + `},`
	}
	r, err := Parse(`{"mode":"exclude","apps":[` + apps +
		`{"kind":"exe","value":` + q(abs("/opt/app")) + `}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Apps) != 1 || r.Apps[0].Value != abs("/opt/app") {
		t.Fatalf("apps = %v", r.Apps)
	}
	// An include list of only the root tunnels everything, as one with nothing matchable does
	r, _ = Parse(`{"mode":"include","apps":[` + strings.TrimSuffix(apps, ",") + `]}`)
	if r.Mode != ModeNone {
		t.Fatalf("rules = %+v", r)
	}
}
