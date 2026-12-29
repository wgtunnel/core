package appsplit

import "strings"

// storePackagePath rewrites a path inside a Windows Store package folder to name the package
// family instead of the full package, so a rule keeps matching after an update. Store apps live
// in WindowsApps\<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>\, and the version and
// architecture change with each update, while <Name>_<PublisherId>, the family, never does.
// Any other path comes back unchanged. The path is expected to be lowercase.
func storePackagePath(p string) string {
	const root = `\windowsapps\`
	i := strings.Index(p, root)
	if i < 0 {
		return p
	}
	start := i + len(root)
	end := strings.IndexByte(p[start:], '\\')
	if end < 0 {
		end = len(p)
	} else {
		end += start
	}
	family, ok := packageFamily(p[start:end])
	if !ok {
		return p
	}
	return p[:start] + family + p[end:]
}

// storePackageFamily is the family a rule for a whole Store package folder names, as
// storePackagePath left it: `...\windowsapps\<family>`. A path to something inside a package, or
// outside WindowsApps, names none.
func storePackageFamily(p string) (string, bool) {
	const root = `\windowsapps\`
	i := strings.Index(p, root)
	if i < 0 {
		return "", false
	}
	family := p[i+len(root):]
	if family == "" || strings.ContainsAny(family, `\/`) || strings.Count(family, "_") != 1 {
		return "", false
	}
	return family, true
}

// packageFamily turns a package full name into its family name, <Name>_<PublisherId>.
func packageFamily(full string) (string, bool) {
	parts := strings.Split(full, "_")
	if len(parts) != 5 || parts[0] == "" || parts[4] == "" || !isVersion(parts[1]) {
		return "", false
	}
	return parts[0] + "_" + parts[4], true
}

func isVersion(s string) bool {
	if strings.Count(s, ".") != 3 {
		return false
	}
	for _, c := range s {
		if c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}
