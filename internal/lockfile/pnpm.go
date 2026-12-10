package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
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
//
// The parser reads the layout pnpm writes, including resolution mappings that
// span lines. Anything else in the packages section (other indentation, an
// inline entry, a resolution that is not a mapping or never closes, a URL on
// its own line) is an error, so the lockfile is reported instead of leaving a
// package out of the source audit.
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
		inFields   bool // the entry has had a field line
		inResBlock bool
		e          pnpmEntry

		flow     string // a resolution flow mapping still open
		flowLine int
	)
	flush := func() {
		if !inEntry {
			return
		}
		inEntry, inFields, inResBlock = false, false, false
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
		indent := len(line) - len(strings.TrimLeft(line, " "))
		blank := trimmed == "" || strings.HasPrefix(trimmed, "#")

		if flow != "" {
			// An entry key or top-level key means the mapping never closed.
			if !blank && indent <= 2 {
				return nil, pnpmErr(flowLine, "resolution mapping is not closed")
			}
			flow += "\n" + trimmed
			open, err := e.setFlow(flow, flowLine)
			if err != nil {
				return nil, err
			}
			if !open {
				flow = ""
			}
			continue
		}
		if blank {
			continue
		}

		if indent == 0 {
			flush()
			inPackages = false
			if trimmed == "---" {
				continue
			}
			key, val, _ := strings.Cut(trimmed, ":")
			val = strings.TrimSpace(val)
			switch unquoteYAML(key) {
			case "lockfileVersion":
				if m, ok := pnpmMajor(val); ok {
					major = m
				}
			case "packages":
				if val != "" && val != "{}" && !strings.HasPrefix(val, "#") {
					return nil, pnpmErr(lineNo, "packages is not a block mapping")
				}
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
			key, inline, ok := pnpmEntryKey(trimmed)
			if !ok || (inline != "" && inline != "{}") {
				return nil, pnpmErr(lineNo, "unsupported package entry")
			}
			inEntry = true
			e = pnpmEntry{key: key, keyLine: lineNo}
		case indent == 4 && inEntry:
			inFields, inResBlock = true, false
			key, val, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			switch unquoteYAML(key) {
			case "resolution":
				e.resLine = lineNo
				if val == "" {
					inResBlock = true
					continue
				}
				if !strings.HasPrefix(val, "{") {
					return nil, pnpmErr(lineNo, "resolution is not a mapping")
				}
				open, err := e.setFlow(val, lineNo)
				if err != nil {
					return nil, err
				}
				if open {
					flow, flowLine = val, lineNo
				}
			case "name":
				e.name = unquoteYAML(val)
			case "version":
				e.version = unquoteYAML(val)
			}
		case indent >= 6 && inFields:
			if !inResBlock {
				continue
			}
			key, val, ok := strings.Cut(trimmed, ":")
			if !ok {
				continue
			}
			if err := e.setResolution(unquoteYAML(key), unquoteYAML(val), lineNo); err != nil {
				return nil, err
			}
		default:
			return nil, pnpmErr(lineNo, "unexpected indentation in packages")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if flow != "" {
		return nil, pnpmErr(flowLine, "resolution mapping is not closed")
	}
	flush()
	return out, nil
}

func pnpmErr(line int, msg string) error {
	return fmt.Errorf("line %d: %s", line, msg)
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

func (e *pnpmEntry) setResolution(key, val string, line int) error {
	switch key {
	case "tarball", "repo":
		// The URL on a line of its own would go unread: refuse it.
		if val == "" {
			return pnpmErr(line, "resolution "+key+" has no value on its line")
		}
		if key == "repo" {
			e.repo = val
			return nil
		}
		e.tarball, e.tarballAt = val, line
	case "type":
		e.resType = val
	case "directory":
		e.directory = true
	}
	return nil
}

// setFlow applies a resolution flow mapping that starts on line and may span
// lines joined with "\n". open is true while its closing brace is not read.
func (e *pnpmEntry) setFlow(text string, line int) (open bool, err error) {
	pairs, closed := pnpmFlowMap(text)
	if !closed {
		return true, nil
	}
	for _, p := range pairs {
		if err := e.setResolution(p.key, p.val, line+strings.Count(text[:p.off], "\n")); err != nil {
			return false, err
		}
	}
	return false, nil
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

// pnpmEntryKey splits a "  key:" line into the key, unquoted, and the inline
// value of a "  key: {}" line.
func pnpmEntryKey(trimmed string) (key, inline string, ok bool) {
	if strings.HasSuffix(trimmed, ":") {
		return unquoteYAML(strings.TrimSuffix(trimmed, ":")), "", true
	}
	if i := strings.Index(trimmed, ": "); i > 0 {
		return unquoteYAML(trimmed[:i]), strings.TrimSpace(trimmed[i+2:]), true
	}
	return "", "", false
}

// pnpmPair is one "key: value" of a flow mapping; off is where the key starts.
type pnpmPair struct {
	key, val string
	off      int
}

// pnpmFlowMap parses a flow mapping such as "{integrity: sha512-…, tarball:
// https://…}", whose lines may be joined with "\n". closed is false when s
// ends before the closing brace. Commas and braces in quoted scalars or nested
// collections do not split pairs, and "# comments" are dropped.
func pnpmFlowMap(s string) (pairs []pnpmPair, closed bool) {
	b := []byte(s)
	depth, from := 0, 0
	var quote byte
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				if i+1 < len(b) && b[i+1] == '\'' {
					i++ // '' is an escaped quote
				} else {
					quote = 0
				}
			}
		case quote == '"':
			switch c {
			case '\\':
				i++
			case '"':
				quote = 0
			}
		case c == '#' && (i == 0 || b[i-1] == ' ' || b[i-1] == '\t' || b[i-1] == '\n'):
			for i < len(b) && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		case (c == '\'' || c == '"') && pnpmScalarStart(b, i):
			quote = c
		case c == '{' || c == '[':
			depth++
			if depth == 1 {
				from = i + 1
			}
		case c == '}' || c == ']':
			depth--
			if depth == 0 {
				return pnpmAddPair(pairs, b, from, i), true
			}
		case c == ',' && depth == 1:
			pairs = pnpmAddPair(pairs, b, from, i)
			from = i + 1
		}
	}
	return nil, false
}

// pnpmScalarStart reports whether b[i] opens a scalar: only whitespace lies
// between it and a flow indicator, a ':' separator, or the start.
func pnpmScalarStart(b []byte, i int) bool {
	j := i - 1
	for j >= 0 && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n') {
		j--
	}
	return j < 0 || strings.IndexByte("{[,:", b[j]) >= 0
}

// pnpmAddPair appends the "key: value" in b[from:to]. A value that spans lines
// is folded onto one.
func pnpmAddPair(pairs []pnpmPair, b []byte, from, to int) []pnpmPair {
	part := string(b[from:to])
	k, v, ok := strings.Cut(part, ":")
	key := strings.TrimSpace(k)
	if !ok || key == "" {
		return pairs
	}
	return append(pairs, pnpmPair{
		key: unquoteYAML(key),
		val: unquoteYAML(strings.Join(strings.Fields(v), " ")),
		off: from + strings.Index(part, key),
	})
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
