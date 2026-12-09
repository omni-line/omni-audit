package lockfile

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// ParsePNPM extracts locked packages from pnpm-lock.yaml (lockfileVersion
// 5.x, 6.x, and 9.x). Only the top-level "packages" section is read.
//
// pnpm records no URL for a package from the configured registry unless
// lockfileIncludeTarballUrl is set, so most entries have an empty URL: they
// still carry an exact version for the malicious-package audit. Tarball and
// git dependencies keep their URL. Directory (file:) dependencies are marked
// Local.
func ParsePNPM(data []byte) ([]Resolved, error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	var (
		out    []Resolved
		seen   = map[string]struct{}{}
		major  = 9
		lineNo int

		inPackages bool
		inEntry    bool
		inResBlock bool
		e          pnpmEntry
	)
	flush := func() {
		if !inEntry {
			return
		}
		inEntry, inResBlock = false, false
		r, ok := e.resolved(major)
		if !ok {
			return
		}
		k := r.Name + "@" + r.Version + "\x00" + r.URL
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		out = append(out, r)
	}

	for sc.Scan() {
		lineNo++
		line := strings.TrimRight(sc.Text(), " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))

		if indent == 0 {
			flush()
			inPackages = false
			if trimmed == "---" {
				continue
			}
			key, val, _ := strings.Cut(trimmed, ":")
			switch strings.TrimSpace(key) {
			case "lockfileVersion":
				if m, ok := pnpmMajor(val); ok {
					major = m
				}
			case "packages":
				inPackages = true
			}
			continue
		}
		if !inPackages {
			continue
		}

		switch {
		case indent == 2:
			flush()
			key, ok := pnpmEntryKey(trimmed)
			if !ok {
				continue
			}
			inEntry = true
			e = pnpmEntry{key: key, keyLine: lineNo}
		case !inEntry:
			continue
		case indent == 4:
			inResBlock = false
			key, val, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			switch strings.TrimSpace(key) {
			case "resolution":
				e.resLine = lineNo
				if val == "" {
					inResBlock = true
					continue
				}
				for k, v := range pnpmFlowMap(val) {
					e.setResolution(k, v, lineNo)
				}
			case "name":
				e.name = unquoteYAML(val)
			case "version":
				e.version = unquoteYAML(val)
			}
		case indent >= 6 && inResBlock:
			key, val, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			e.setResolution(strings.TrimSpace(key), unquoteYAML(strings.TrimSpace(val)), lineNo)
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// pnpmEntry collects the fields of one package entry.
type pnpmEntry struct {
	key       string
	keyLine   int
	name      string
	version   string
	tarball   string
	repo      string
	resType   string
	directory bool
	resLine   int
	tarballAt int
}

func (e *pnpmEntry) setResolution(key, val string, line int) {
	switch key {
	case "tarball":
		e.tarball, e.tarballAt = val, line
	case "repo":
		e.repo = val
	case "type":
		e.resType = val
	case "directory":
		e.directory = true
	}
}

// resolved turns the entry into a Resolved, or ok=false when no package name
// can be recovered.
func (e *pnpmEntry) resolved(major int) (Resolved, bool) {
	keyName, keyVersion := pnpmKeyNameVersion(e.key, major)
	name := e.name
	if name == "" {
		name = keyName
	}
	version := e.version
	if version == "" {
		version = keyVersion
	}
	if name == "" {
		return Resolved{}, false
	}
	r := Resolved{Name: name, Version: version, Line: e.keyLine}
	switch {
	case e.directory || e.resType == "directory":
		r.Local = true
	case e.tarball != "":
		r.URL = e.tarball
		r.Line = e.tarballAt
	case e.resType == "git" && e.repo != "":
		r.URL = e.repo
		r.Line = e.resLine
	}
	return r, true
}

// pnpmKeyNameVersion splits a packages key into name and version.
//
//	9.x  "@scope/name@1.2.3", "name@1.2.3(peer@1.0.0)", "name@https://…"
//	6.x  "/@scope/name@1.2.3(peer@1.0.0)"
//	5.x  "/@scope/name/1.2.3_peer@1.0.0"
//
// Keys of non-registry packages before 9.x ("github.com/…", "file:…") carry
// no name; those entries have name and version fields instead. A version that
// is a URL or a path is dropped.
func pnpmKeyNameVersion(key string, major int) (name, version string) {
	registry := strings.HasPrefix(key, "/")
	if !registry && major < 9 {
		return "", ""
	}
	key = strings.TrimPrefix(key, "/")
	if registry && major < 6 {
		i := strings.LastIndex(key, "/")
		if i <= 0 {
			return "", ""
		}
		name, version = key[:i], key[i+1:]
		if j := strings.IndexByte(version, '_'); j >= 0 {
			version = version[:j]
		}
		return name, version
	}
	if key == "" {
		return "", ""
	}
	// Search after the first byte so a scope's '@' is not taken as the version.
	at := strings.IndexByte(key[1:], '@')
	if at < 0 {
		return "", ""
	}
	at++
	name, version = key[:at], key[at+1:]
	if j := strings.IndexByte(version, '('); j >= 0 {
		version = version[:j]
	}
	if strings.ContainsAny(version, ":/") {
		version = ""
	}
	return name, version
}

// pnpmEntryKey returns the key of a "  key:" line, unquoted. Inline values
// ("  key: {}") are accepted too.
func pnpmEntryKey(trimmed string) (string, bool) {
	if strings.HasSuffix(trimmed, ":") {
		return unquoteYAML(strings.TrimSuffix(trimmed, ":")), true
	}
	if i := strings.LastIndex(trimmed, ": {"); i > 0 {
		return unquoteYAML(trimmed[:i]), true
	}
	return "", false
}

// pnpmFlowMap parses a one-line flow mapping such as
// "{integrity: sha512-…, tarball: https://…}".
func pnpmFlowMap(s string) map[string]string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil
	}
	out := map[string]string{}
	for _, part := range strings.Split(s[1:len(s)-1], ", ") {
		k, v, ok := strings.Cut(part, ": ")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = unquoteYAML(strings.TrimSpace(v))
	}
	return out
}

func pnpmMajor(val string) (int, bool) {
	v := unquoteYAML(strings.TrimSpace(val))
	if i := strings.IndexByte(v, '.'); i >= 0 {
		v = v[:i]
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
}

// unquoteYAML removes single or double quotes around a YAML scalar. A doubled
// single quote inside single quotes is an escaped quote.
func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return s
	}
	switch {
	case s[0] == '\'' && s[len(s)-1] == '\'':
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	case s[0] == '"' && s[len(s)-1] == '"':
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	return s
}
