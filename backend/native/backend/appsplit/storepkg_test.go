package appsplit

import "testing"

func TestStorePackagePath(t *testing.T) {
	cases := map[string]string{
		`c:\program files\windowsapps\spotifyab.spotifymusic_1.250.0.0_x64__zpdnekdrzrea0\spotify.exe`: `c:\program files\windowsapps\spotifyab.spotifymusic_zpdnekdrzrea0\spotify.exe`,
		`c:\program files\windowsapps\spotifyab.spotifymusic_1.251.3.0_x64__zpdnekdrzrea0`:             `c:\program files\windowsapps\spotifyab.spotifymusic_zpdnekdrzrea0`,
		`d:\windowsapps\app.x_2.0.0.0_neutral_split.scale-100_8wekyb3d8bbwe\a.exe`:                     `d:\windowsapps\app.x_8wekyb3d8bbwe\a.exe`,
		// not a package folder
		`c:\program files\windowsapps\deleted\a.exe`: `c:\program files\windowsapps\deleted\a.exe`,
		`c:\program files\app\a.exe`:                 `c:\program files\app\a.exe`,
		`c:\windowsapps_x\a_1.0.0.0_x64__p\a.exe`:    `c:\windowsapps_x\a_1.0.0.0_x64__p\a.exe`,
	}
	for in, want := range cases {
		if got := storePackagePath(in); got != want {
			t.Errorf("%q:\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestStorePackageFamily(t *testing.T) {
	cases := map[string]string{
		`c:\program files\windowsapps\microsoft.microsoftofficehub_8wekyb3d8bbwe`: "microsoft.microsoftofficehub_8wekyb3d8bbwe",
		`d:\windowsapps\app.x_8wekyb3d8bbwe`:                                      "app.x_8wekyb3d8bbwe",
		// a file inside a package, a folder that isn't a package, or no package at all
		`c:\program files\windowsapps\app.x_8wekyb3d8bbwe\a.exe`: "",
		`c:\program files\windowsapps\deleted`:                   "",
		`c:\program files\windowsapps\`:                          "",
		`c:\program files\app`:                                   "",
	}
	for in, want := range cases {
		got, ok := storePackageFamily(in)
		if got != want || ok != (want != "") {
			t.Errorf("%q: got %q %v, want %q", in, got, ok, want)
		}
	}
}
