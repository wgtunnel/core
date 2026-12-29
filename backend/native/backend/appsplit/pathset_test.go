//go:build darwin || windows

package appsplit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPathSetMatchesFolders(t *testing.T) {
	set := compileApps([]App{
		{KindExecutable, "/Applications/Firefox.app"},
		{KindExecutable, "/usr/local/bin/tool"},
	}).resolve()
	cases := map[string]bool{
		"/Applications/Firefox.app/Contents/MacOS/firefox":                                    true,
		"/Applications/Firefox.app/Contents/MacOS/plugin-container.app/Contents/MacOS/plugin": true,
		"/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox":                  false,
		"/Applications/Firefox.apps/x":                                                        false,
		"/usr/local/bin/tool":                                                                 true,
		"/usr/local/bin/tool2":                                                                false,
		"":                                                                                    false,
	}
	for exe, want := range cases {
		if got := set.match(1, exe); got != want {
			t.Errorf("%q: %v, want %v", exe, got, want)
		}
	}
}

func TestPathSetFoldsCaseOnWindows(t *testing.T) {
	set := newPathSet([]App{{KindExecutable, `C:\Users\me\AppData\Local\Discord`}}, true).resolve()
	for exe, want := range map[string]bool{
		`c:\users\ME\appdata\local\discord\app-1.0.9\Discord.exe`: true,
		`C:\Users\me\AppData\Local\DiscordPTB\Discord.exe`:        false,
	} {
		if got := set.match(1, exe); got != want {
			t.Errorf("%q: %v, want %v", exe, got, want)
		}
	}
}

func TestPathSetFollowsLinkedFolders(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(filepath.Join(real, "App.app", "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no symlinks:", err)
	}
	set := newPathSet([]App{{KindExecutable, filepath.Join(link, "App.app")}}, false).resolve()
	exe, _ := filepath.EvalSymlinks(filepath.Join(real, "App.app"))
	if !set.match(1, filepath.Join(exe, "Contents", "MacOS", "app")) {
		t.Fatal("rule through a linked folder doesn't match the real path")
	}
}

func TestPathSetMatchesStoreAppsAcrossUpdates(t *testing.T) {
	set := newPathSet([]App{{KindExecutable, `C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.250.0.0_x64__zpdnekdrzrea0`}}, true).resolve()
	for exe, want := range map[string]bool{
		`C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.251.3.0_x64__zpdnekdrzrea0\Spotify.exe`:   true,
		`C:\Program Files\WindowsApps\SpotifyAB.SpotifyMusic_1.251.3.0_arm64__zpdnekdrzrea0\Spotify.exe`: true,
		`C:\Program Files\WindowsApps\SpotifyAB.Other_1.0.0.0_x64__zpdnekdrzrea0\Other.exe`:              false,
	} {
		if got := set.match(1, exe); got != want {
			t.Errorf("%q: %v, want %v", exe, got, want)
		}
	}
}

func TestPathSetMatchesStorePackageIdentity(t *testing.T) {
	old := procPackageFamily
	t.Cleanup(func() { procPackageFamily = old })
	families := map[int]string{
		10: "Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe",
		11: "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
	}
	procPackageFamily = func(pid int) string { return families[pid] }

	s := newPathSet([]App{
		{Kind: KindExecutable, Value: `C:\Program Files\WindowsApps\Microsoft.MicrosoftOfficeHub_159.0.4402.78_neutral__8wekyb3d8bbwe`},
	}, true).resolve()
	// Copilot is a sparse package: its program sits outside WindowsApps
	if !s.match(10, `C:\Program Files (x86)\Microsoft\Copilot\Application\copilot.exe`) {
		t.Error("a process with the package's identity didn't match")
	}
	if s.match(11, `C:\Windows\System32\curl.exe`) {
		t.Error("another package's process matched")
	}
	if s.match(12, `C:\Windows\System32\curl.exe`) {
		t.Error("an unpackaged process matched")
	}

	// A rule for one file inside a package doesn't stand for the whole package
	file := newPathSet([]App{
		{Kind: KindExecutable, Value: `C:\Program Files\WindowsApps\Microsoft.MicrosoftOfficeHub_159.0.4402.78_neutral__8wekyb3d8bbwe\a.exe`},
	}, true).resolve()
	if file.match(10, `C:\Program Files (x86)\Microsoft\Copilot\Application\copilot.exe`) {
		t.Error("a file rule matched by identity")
	}
}
