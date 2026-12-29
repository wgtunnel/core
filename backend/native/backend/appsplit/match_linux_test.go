package appsplit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdEscape(t *testing.T) {
	if got := systemdEscape("org.foo-bar_baz"); got != `org.foo\x2dbar_baz` {
		t.Fatalf("got %q", got)
	}
}

func TestScopeMatches(t *testing.T) {
	firefox := App{KindDesktop, "org.mozilla.firefox"}
	dashed := App{KindDesktop, "my-app.desktop"}
	mpv := App{KindFlatpak, "io.mpv.Mpv"}
	httpie := App{KindSnap, "httpie"}
	cases := []struct {
		name string
		app  App
		want bool
	}{
		{"app-gnome-org.mozilla.firefox-12345.scope", firefox, true},
		{"app-org.mozilla.firefox-12345.scope", firefox, true},
		{"app-org.mozilla.firefox@3f2a.service", firefox, true},
		{"app-flatpak-org.mozilla.firefox-99.scope", firefox, true},
		{"app-gnome-org.mozilla.firefoxbeta-1.scope", firefox, false},
		{"org.mozilla.firefox.scope", firefox, false},
		{"app-gnome-org.mozilla.firefox-1.slice", firefox, false},
		{`app-gnome-my\x2dapp-7.scope`, dashed, true},
		{"app-gnome-my-app-7.scope", dashed, false},
		{"app-flatpak-io.mpv.Mpv-2237938526.scope", mpv, true},
		{"app-gnome-io.mpv.Mpv-1.scope", mpv, false},
		{"snap.httpie.http-c053f6e7-e198-48b1-bf13-4a6a20808eae.scope", httpie, true},
		{"snap.httpiex.http-1.scope", httpie, false},
		{"session-4.scope", firefox, false},
	}
	for _, c := range cases {
		if got := scopeMatches(c.name, c.app); got != c.want {
			t.Errorf("scopeMatches(%q, %v) = %v, want %v", c.name, c.app, got, c.want)
		}
	}
}

func TestLinuxSetFollowsLinks(t *testing.T) {
	dir := t.TempDir()
	v1, v2 := filepath.Join(dir, "app-1.0"), filepath.Join(dir, "app-2.0")
	link := filepath.Join(dir, "app")
	for _, f := range []string{v1, v2} {
		if err := os.WriteFile(f, nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(v1, link); err != nil {
		t.Fatal(err)
	}
	set := compileApps([]App{{KindExecutable, link}})
	if m := set.resolve(); !m.match(1, v1) || !m.match(1, link) || m.match(1, v2) {
		t.Fatal("listed link doesn't match its target alone")
	}
	// An update repoints the link: the next decision follows it
	_ = os.Remove(link)
	if err := os.Symlink(v2, link); err != nil {
		t.Fatal(err)
	}
	if m := set.resolve(); !m.match(1, v2) || m.match(1, v1) {
		t.Fatal("repointed link not followed")
	}
}

func TestLinuxSetMatchesOwnScope(t *testing.T) {
	cg := readCgroup2Path("/proc/self")
	if cg == "" {
		t.Skip("no cgroup v2 path")
	}
	parts := strings.Split(strings.Trim(cg, "/"), "/")
	leaf := parts[len(parts)-1]
	if !strings.HasPrefix(leaf, "app-") || !strings.HasSuffix(leaf, ".scope") {
		t.Skipf("not in an app scope: %s", leaf)
	}
	// app-<launcher>-<id>-<random>.scope: take the second-to-last dash segment as the id
	segs := strings.Split(strings.TrimSuffix(leaf, ".scope"), "-")
	id := segs[len(segs)-2]
	set := compileApps([]App{{KindDesktop, id}})
	if !set.resolve().match(os.Getpid(), "") {
		t.Fatalf("own scope %s not matched by %s", leaf, id)
	}
}

// A listed folder stands for the app installed in it: its launcher can start another of its
// programs, as Ladybird's bin/ladybird runs as libexec/ladybird-hub.
func TestLinuxSetMatchesFolders(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "ladybird")
	for _, f := range []string{"bin/ladybird", "libexec/ladybird-hub"} {
		p := filepath.Join(app, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A link to the folder matches what's in its target
	link := filepath.Join(dir, "lb")
	if err := os.Symlink(app, link); err != nil {
		t.Fatal(err)
	}
	set := compileApps([]App{{KindExecutable, link + "/"}}).resolve()
	cases := map[string]bool{
		filepath.Join(app, "libexec/ladybird-hub"): true,
		filepath.Join(app, "bin/ladybird"):         true,
		app + "-other/bin/x":                       false,
		filepath.Join(dir, "elsewhere"):            false,
	}
	for exe, want := range cases {
		if got := set.match(0, exe); got != want {
			t.Errorf("match(%q) = %v, want %v", exe, got, want)
		}
	}
	// The root folder is never a prefix for everything
	if root := compileApps([]App{{KindExecutable, "/"}}).resolve(); root.match(0, "/usr/bin/curl") {
		t.Error("the root folder matched every program")
	}
}
