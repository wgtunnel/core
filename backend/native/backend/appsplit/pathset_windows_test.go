package appsplit

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A rule through a junction matches the program by its real path, as Windows reports it, and
// follows the junction when it's pointed elsewhere.
func TestPathSetFollowsJunctions(t *testing.T) {
	dir := t.TempDir()
	v1, v2 := filepath.Join(dir, "app-1.0"), filepath.Join(dir, "app-2.0")
	for _, d := range []string{v1, v2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "app.exe"), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	junction := filepath.Join(dir, "current")
	point := func(target string) {
		t.Helper()
		_ = os.Remove(junction)
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
			t.Skipf("no junction: %v %s", err, out)
		}
	}
	// The temp folder can be a short 8.3 name: the program is reported by its long, real path
	exe := func(d string) string {
		t.Helper()
		p, err := realPath(filepath.Join(d, "app.exe"))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	point(v1)
	set := compileApps([]App{{KindExecutable, filepath.Join(junction, "app.exe")}})
	if m := set.resolve(); !m.match(1, exe(v1)) || m.match(1, exe(v2)) {
		t.Fatal("rule through a junction doesn't match the program it reaches")
	}
	// An update points the junction at the new version: the next decision follows it
	point(v2)
	if m := set.resolve(); !m.match(1, exe(v2)) || m.match(1, exe(v1)) {
		t.Fatal("repointed junction not followed")
	}
}

// A rule under a non-English folder name, through a junction, as in a Cyrillic user profile.
func TestPathSetFollowsJunctionsUnicode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Пользователь")
	real := filepath.Join(dir, "Программа")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "приложение.exe"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(dir, "ссылка")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, real).CombinedOutput(); err != nil {
		t.Skipf("no junction: %v %s", err, out)
	}
	want, err := realPath(filepath.Join(real, "приложение.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if !compileApps([]App{{KindExecutable, filepath.Join(junction, "приложение.exe")}}).resolve().match(1, want) {
		t.Fatalf("rule through %s doesn't match %s", junction, want)
	}
}

// A path past MAX_PATH resolves: Go makes its processes long-path aware, whatever the system
// setting.
func TestRealPathLong(t *testing.T) {
	p := t.TempDir()
	for len(p) < 300 {
		p = filepath.Join(p, "a-rather-long-folder-name")
	}
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(p, "app.exe")
	if err := os.WriteFile(exe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := realPath(exe)
	if err != nil {
		t.Fatalf("%d-character path: %v", len(exe), err)
	}
	if len(got) < 300 || filepath.Base(got) != "app.exe" {
		t.Fatalf("got %q", got)
	}
}
