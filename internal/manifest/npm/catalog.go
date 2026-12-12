package npm

import (
	"path/filepath"
	"strings"

	"github.com/omni-line/omni-audit/internal/manifest"
)

const workspaceFile = "pnpm-workspace.yaml"

// ResolveCatalogs replaces pnpm "catalog:" and "catalog:<name>" versions with
// the constraint declared in the nearest pnpm-workspace.yaml, looking from the
// manifest's directory up to root. The nearest file wins. When no file or no
// entry is found the package is kept with an empty version, never with the
// catalog token.
func ResolveCatalogs(root, manifestPath string, deps []manifest.Dependency) []manifest.Dependency {
	var catalogs map[string]map[string]string
	loaded := false
	for i, d := range deps {
		name, ok := catalogName(d.Version)
		if !ok {
			continue
		}
		if !loaded {
			catalogs = nearestCatalogs(root, filepath.Dir(manifestPath))
			loaded = true
		}
		deps[i].Version = catalogs[name][d.Name]
	}
	return deps
}

// catalogName returns the catalog a version refers to. "catalog:" and
// "catalog:default" are the default catalog.
func catalogName(version string) (string, bool) {
	v := strings.TrimSpace(version)
	if len(v) < len("catalog:") || !strings.EqualFold(v[:len("catalog:")], "catalog:") {
		return "", false
	}
	name := strings.TrimSpace(v[len("catalog:"):])
	if name == "" {
		name = "default"
	}
	return name, true
}

func nearestCatalogs(root, dir string) map[string]map[string]string {
	root = filepath.Clean(root)
	dir = filepath.Clean(dir)
	for {
		if data, err := manifest.ReadFile(filepath.Join(dir, workspaceFile)); err == nil {
			return parseCatalogs(data)
		}
		if dir == root {
			return nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

// parseCatalogs reads the "catalog:" and "catalogs:" maps of a
// pnpm-workspace.yaml. It handles the block form pnpm documents and ignores
// everything else.
func parseCatalogs(data []byte) map[string]map[string]string {
	out := map[string]map[string]string{}
	set := func(cat, pkg, version string) {
		if out[cat] == nil {
			out[cat] = map[string]string{}
		}
		out[cat][pkg] = version
	}
	section, cur := "", ""
	childIndent := -1
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(stripComment(raw), " \t\r")
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" {
			continue
		}
		indent := len(line) - len(trimmed)
		key, val, ok := splitKeyValue(trimmed)
		if !ok {
			continue
		}
		if indent == 0 {
			section, cur, childIndent = "", "", -1
			switch key {
			case "catalog":
				section, cur = "catalog", "default"
			case "catalogs":
				section = "catalogs"
			}
			continue
		}
		switch section {
		case "catalog":
			set("default", key, val)
		case "catalogs":
			if childIndent < 0 {
				childIndent = indent
			}
			if indent == childIndent {
				cur = key
			} else if cur != "" && indent > childIndent {
				set(cur, key, val)
			}
		}
	}
	return out
}

// splitKeyValue splits "key: value" where the key may be quoted.
func splitKeyValue(s string) (key, val string, ok bool) {
	if s[0] == '\'' || s[0] == '"' {
		end := strings.IndexByte(s[1:], s[0])
		if end < 0 {
			return "", "", false
		}
		key = s[1 : 1+end]
		rest := strings.TrimLeft(s[2+end:], " \t")
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		return key, unquote(strings.TrimSpace(rest[1:])), true
	}
	i := strings.Index(s, ":")
	for i >= 0 && i+1 < len(s) && s[i+1] != ' ' && s[i+1] != '\t' {
		next := strings.Index(s[i+1:], ":")
		if next < 0 {
			i = -1
			break
		}
		i += 1 + next
	}
	if i < 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:i]), unquote(strings.TrimSpace(s[i+1:])), true
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// stripComment drops a trailing "# comment" that sits outside quotes.
func stripComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return s[:i]
		}
	}
	return s
}
