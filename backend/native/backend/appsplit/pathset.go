//go:build darwin || windows

package appsplit

import "strings"

// pathSet matches a process by its executable: a listed file itself, or anything inside a listed
// folder, such as a macOS app bundle with its helpers and XPC services, or a Windows app folder
// whose versioned subfolders an updater replaces. On Windows a Store app's package folder stands
// for its package family, so it keeps matching across updates.
//
// A package folder also matches a process that runs with that package's identity from a program
// outside it: a sparse package, such as Copilot, runs from its own folder in Program Files, and a
// packaged app may start system programs inside its package. Windows reports the identity; a
// process given no identity (a shell Windows Terminal opens) matches only by its path.
type pathSet struct {
	values   []string
	foldCase bool
}

func newPathSet(apps []App, foldCase bool) *pathSet {
	s := &pathSet{foldCase: foldCase}
	for _, a := range apps {
		if a.Kind == KindExecutable {
			s.values = append(s.values, strings.TrimRight(a.Value, `/\`))
		}
	}
	return s
}

func (s *pathSet) empty() bool { return len(s.values) == 0 }

func (s *pathSet) resolve() procMatcher {
	m := &pathMatcher{files: map[string]struct{}{}, families: map[string]struct{}{}, foldCase: s.foldCase}
	for _, v := range s.values {
		m.add(v)
		// The OS reports a process's program by its real path: /tmp is /private/tmp on macOS
		if real, err := realPath(v); err == nil && real != v {
			m.add(real)
		}
	}
	return m
}

// pathMatcher is a pathSet with its paths resolved for one decision.
type pathMatcher struct {
	files    map[string]struct{}
	folders  []string
	families map[string]struct{}
	foldCase bool
}

func (m *pathMatcher) add(v string) {
	if m.foldCase {
		v = storePackagePath(strings.ToLower(v))
		if family, ok := storePackageFamily(v); ok {
			m.families[family] = struct{}{}
		}
	}
	if _, ok := m.files[v]; ok {
		return
	}
	m.files[v] = struct{}{}
	m.folders = append(m.folders, v+"/", v+`\`)
}

func (m *pathMatcher) match(pid int, exe string) bool {
	if exe != "" {
		if m.foldCase {
			exe = storePackagePath(strings.ToLower(exe))
		}
		if _, ok := m.files[exe]; ok {
			return true
		}
		for _, f := range m.folders {
			if strings.HasPrefix(exe, f) {
				return true
			}
		}
	}
	if len(m.families) == 0 || pid <= 0 {
		return false
	}
	family := procPackageFamily(pid)
	if family == "" {
		return false
	}
	_, ok := m.families[strings.ToLower(family)]
	return ok
}
