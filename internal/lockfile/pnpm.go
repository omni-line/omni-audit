package lockfile

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ParsePNPM extracts locked packages from pnpm-lock.yaml (lockfileVersion
// 5.x, 6.x, and 9.x). Entries come from the top-level "packages" section; the
// "snapshots" section is checked, as pnpm 9 and later install from it.
//
// pnpm records no URL for a package from the configured registry unless
// lockfileIncludeTarballUrl is set, so most entries have an empty URL: they
// still carry an exact version for the malicious-package audit. Tarball and
// git dependencies keep their URL, and a runtime (node, deno, bun) yields one
// entry for each host its variants download from. Directory (file:)
// dependencies are marked Local.
//
// An entry is read as pnpm reads it. The name and version come from the key,
// and from the name and version fields where the key has none. The resolution
// type alone picks what is fetched: the tarball with no type, the repo of a
// git resolution, the url of a binary one. Before 9.x the registry field of a
// resolution is a URL too: pnpm 7 and earlier download the package from it.
//
// The parser reads the layout pnpm writes, including resolution mappings that
// span lines and quoted, escaped, or commented values. Anything else is an
// error, so the lockfile is reported instead of leaving a package out of the
// audit, or auditing another package than the one pnpm installs:
//
//   - other indentation, an inline entry, a document that starts on the line
//     of its "---" marker, anchors, aliases, tags, and merge keys;
//   - a resolution that is not a mapping or never closes, a URL that is null,
//     on its own line, in a block scalar, or that pnpm could read as another
//     host than the audit does, and a resolution type pnpm does not fetch
//     itself;
//   - a lockfileVersion that is unreadable or comes after the packages;
//   - a resolution, name, or version in a snapshot, and 9.x packages with no
//     snapshots, which pnpm 9 reads as a lockfile written before 9.x;
//   - a name or version that contradicts the key, a key that versions of pnpm
//     split in different ways, and a registry package whose name or version
//     would change the URL pnpm downloads it from.
func ParsePNPM(data []byte) ([]Resolved, error) {
	// pnpm strips a byte order mark; left in, it would hide lockfileVersion.
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	// YAML reads CRLF and a lone CR as line breaks: split lines as pnpm
	// does, or a CR could hide a field or an entry inside another line.
	if bytes.IndexByte(data, '\r') >= 0 {
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		data = bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	var (
		out    []Resolved
		seen   = map[string]struct{}{}
		major  = 9
		lineNo int

		section    int  // pnpmPackages or pnpmSnapshots inside one, else 0
		sections   bool // the document has had a packages or snapshots section
		pkgLine    int  // line of the first packages entry of the document
		snapshots  bool // the document has snapshots, or an empty mapping of them
		inEntry    bool // packages: an entry is open
		inFields   bool // the entry has had a field line
		inResBlock bool
		resIndent  int  // indentation of the block resolution's fields
		inVariants bool // deeper lines are the variants of the block resolution
		nested     bool // deeper lines are a resolution value that is not read
		inScalar   bool // the last field was name or version
		e          pnpmEntry

		snapEntry  bool // snapshots: an entry is open
		snapFields bool // the snapshot has had a field line

		flow     string // a resolution flow mapping still open
		flowLine int

		blockIndent = -1 // indentation of the line that opened a block scalar
	)
	flush := func() error {
		if !inEntry {
			return nil
		}
		inEntry, inFields, inResBlock = false, false, false
		rs, err := e.resolved(major)
		if err != nil {
			return err
		}
		for _, r := range rs {
			// A file: dependency and a registry package may share name and
			// version: keep both, or the registry one skips the audit.
			k := r.Name + "@" + r.Version + "\x00" + r.URL + "\x00" + strconv.FormatBool(r.Local)
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, r)
		}
		return nil
	}

	// endDocument checks what only shows once a document has been read.
	endDocument := func() error {
		// pnpm 9 reads a lockfile with no snapshots as one written before
		// 9.x, after rewriting its keys: the packages audited would not be
		// the ones it installs. pnpm writes a snapshot for every package.
		if major >= 9 && pkgLine != 0 && !snapshots {
			return pnpmErr(pkgLine, "packages without snapshots")
		}
		sections, pkgLine, snapshots = false, 0, false
		return nil
	}

	for sc.Scan() {
		lineNo++
		line := strings.TrimRight(sc.Text(), " \t\r")
		trimmed := pnpmTrim(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		blank := trimmed == "" || strings.HasPrefix(trimmed, "#")

		if flow != "" {
			// An entry key or top-level key means the mapping never closed.
			if !blank && indent <= 2 {
				return nil, pnpmErr(flowLine, "resolution mapping is not closed")
			}
			// pnpm writes a resolution on one line. Bound the lines kept
			// open, and rescan the mapping only when a line may close it.
			if lineNo-flowLine >= pnpmMaxFlowLines || len(flow)+len(trimmed) >= pnpmMaxFlowBytes {
				return nil, pnpmErr(flowLine, "resolution mapping is too long")
			}
			flow += "\n" + trimmed
			if !strings.ContainsAny(trimmed, "}]") {
				continue
			}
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
		// Block scalar content is text, whatever it looks like.
		if blockIndent >= 0 {
			if indent > blockIndent {
				continue
			}
			blockIndent = -1
		}
		// A quoted value or flow collection may continue on lines of any
		// indentation, which YAML reads as part of it: lines that look like
		// fields, entries, or lockfileVersion. pnpm writes each value on one
		// line, so refuse one left open (a resolution is read in full).
		v := pnpmLineValue(trimmed)
		resolution := section == pnpmPackages && inEntry && indent == 4 && pnpmIsResolution(trimmed)
		open, err := pnpmValueOpen(v)
		if err != nil {
			return nil, pnpmErr(lineNo, err.Error())
		}
		if open && !resolution {
			return nil, pnpmErr(lineNo, "value continues on another line")
		}
		if pnpmBlockScalar(v) {
			blockIndent = indent
		}

		if indent == 0 {
			if err := flush(); err != nil {
				return nil, err
			}
			section, snapEntry, snapFields = 0, false, false
			if trimmed == "---" || strings.HasPrefix(trimmed, "--- ") || strings.HasPrefix(trimmed, "---\t") {
				// A document start. YAML lets the document begin on the same
				// line, where its keys would go unread; pnpm writes nothing there.
				if rest := pnpmTrim(trimmed[3:]); rest != "" && rest[0] != '#' {
					return nil, pnpmErr(lineNo, "unsupported document start")
				}
				if err := endDocument(); err != nil {
					return nil, err
				}
				continue
			}
			key, val, err := pnpmKeyValue(trimmed)
			if err != nil {
				return nil, pnpmErr(lineNo, err.Error())
			}
			switch key {
			case "lockfileVersion":
				// The version decides how keys are read: never guess it.
				m, ok := pnpmMajor(val)
				if !ok {
					return nil, pnpmErr(lineNo, "unreadable lockfileVersion")
				}
				// pnpm writes it first. After the packages, they would have
				// been read as another version's.
				if sections {
					return nil, pnpmErr(lineNo, "lockfileVersion after the packages")
				}
				major = m
			case "packages", "snapshots":
				if val != "" && val != "{}" && !strings.HasPrefix(val, "#") {
					return nil, pnpmErr(lineNo, key+" is not a block mapping")
				}
				section, sections = pnpmPackages, true
				if key == "snapshots" {
					// An empty mapping is not a missing section.
					section, snapshots = pnpmSnapshots, snapshots || val == "{}"
				}
			}
			continue
		}
		if section == 0 {
			continue
		}
		if section == pnpmSnapshots {
			// pnpm 9 and later install each snapshot, merged with the packages
			// entry it names. A resolution, name, or version here would stand
			// in for the audited one, and pnpm writes none.
			switch {
			case indent == 2:
				key, inline, err := pnpmEntryKey(trimmed)
				if err != nil || key == "<<" || (inline != "" && inline != "{}" && !strings.HasPrefix(inline, "#")) {
					return nil, pnpmErr(lineNo, "unsupported snapshots entry")
				}
				snapEntry, snapFields, snapshots = true, false, true
			case indent == 4 && snapEntry:
				snapFields = true
				if trimmed == "-" || strings.HasPrefix(trimmed, "- ") {
					continue // a sequence item of the previous field
				}
				key, _, err := pnpmKeyValue(trimmed)
				if err != nil {
					return nil, pnpmErr(lineNo, err.Error())
				}
				switch key {
				case "resolution", "name", "version":
					return nil, pnpmErr(lineNo, "snapshots entry holds a "+key)
				}
			case indent >= 6 && snapFields:
			default:
				return nil, pnpmErr(lineNo, "unexpected indentation in snapshots")
			}
			continue
		}

		switch {
		case indent == 2:
			if err := flush(); err != nil {
				return nil, err
			}
			key, inline, err := pnpmEntryKey(trimmed)
			if err != nil || (inline != "" && inline != "{}" && !strings.HasPrefix(inline, "#")) {
				return nil, pnpmErr(lineNo, "unsupported package entry")
			}
			inEntry = true
			e = pnpmEntry{key: key, keyLine: lineNo}
			if pkgLine == 0 {
				pkgLine = lineNo
			}
		case indent == 4 && inEntry:
			inFields, inResBlock, resIndent, inScalar = true, false, 0, false
			inVariants, nested = false, false
			if trimmed == "-" || strings.HasPrefix(trimmed, "- ") {
				continue // a sequence item of the previous field
			}
			key, val, err := pnpmKeyValue(trimmed)
			if err != nil {
				return nil, pnpmErr(lineNo, err.Error())
			}
			switch key {
			case "resolution":
				e.resLine = lineNo
				if val == "" || strings.HasPrefix(val, "#") {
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
			case "name", "version":
				inScalar = true
				v, err := pnpmScalar(val)
				if err != nil {
					return nil, pnpmErr(lineNo, key+": "+err.Error())
				}
				if pnpmNull(val, v) {
					v = "" // to pnpm the field is not there
				}
				if key == "name" {
					e.name, e.nameAt = v, lineNo
				} else {
					e.version, e.versionAt = v, lineNo
				}
			}
		case indent >= 6 && inFields:
			// A deeper line continues the value above it, which would be
			// read only in part: name and version, or a resolution field.
			if inScalar {
				return nil, pnpmErr(lineNo, "value continues on the next line")
			}
			if !inResBlock {
				continue
			}
			if resIndent == 0 {
				resIndent = indent
			}
			if indent > resIndent && inVariants {
				if err := e.setVariantLine(trimmed, lineNo); err != nil {
					return nil, err
				}
				continue
			}
			if indent > resIndent && nested {
				continue
			}
			if indent != resIndent {
				return nil, pnpmErr(lineNo, "resolution value continues on the next line")
			}
			key, val, err := pnpmKeyValue(trimmed)
			if err != nil {
				return nil, pnpmErr(lineNo, err.Error())
			}
			// A field with no value on its line holds the deeper lines below:
			// the variants, or a mapping such as bin that is not read.
			empty := val == "" || strings.HasPrefix(val, "#")
			inVariants = empty && key == "variants"
			nested = empty && !pnpmResolutionKey(key)
			if inVariants {
				continue
			}
			if err := e.setResolution(key, val, lineNo); err != nil {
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
	if err := flush(); err != nil {
		return nil, err
	}
	if err := endDocument(); err != nil {
		return nil, err
	}
	return out, nil
}

// Limits for a resolution flow mapping that spans lines.
const (
	pnpmMaxFlowLines = 32
	pnpmMaxFlowBytes = 16 << 10
)

// Sections of the lockfile that are read.
const (
	pnpmPackages = iota + 1
	pnpmSnapshots
)

func pnpmErr(line int, msg string) error {
	return fmt.Errorf("line %d: %s", line, msg)
}

// pnpmURL is a resolution URL and the line it is on.
type pnpmURL struct {
	val  string
	line int
}

// pnpmEntry collects the fields of one package entry.
type pnpmEntry struct {
	key       string
	keyLine   int
	name      string
	nameAt    int
	version   string
	versionAt int
	resType   string
	resLine   int
	tarball   pnpmURL
	registry  pnpmURL // the registry pnpm before 8 fetches the package from
	repo      string
	url       pnpmURL   // of a binary resolution
	variants  []pnpmURL // every URL in the variants of a variations resolution
}

// pnpmResolutionKey reports whether a resolution field is read. The others
// (integrity, commit, path, directory, bin) do not change what is fetched.
func pnpmResolutionKey(key string) bool {
	switch key {
	case "tarball", "registry", "repo", "url", "type", "variants":
		return true
	}
	return false
}

// setResolution records one resolution field. key is decoded; raw is the value
// as written.
func (e *pnpmEntry) setResolution(key, raw string, line int) error {
	if !pnpmResolutionKey(key) {
		return nil
	}
	if key == "variants" {
		return e.setVariant(key, raw, line)
	}
	val, err := pnpmScalar(raw)
	if err != nil {
		return pnpmErr(line, "resolution "+key+": "+err.Error())
	}
	switch key {
	case "type":
		e.resType = val
		return nil
	case "registry":
		// Checked once the lockfile version and the tarball are known.
		if !pnpmNull(raw, val) {
			e.registry = pnpmURL{val, line}
		}
		return nil
	}
	if pnpmNull(raw, val) {
		// To pnpm the field is not there: a null tarball is a package from
		// the registry, not one at the path "~". pnpm writes none.
		return pnpmErr(line, "resolution "+key+" is null")
	}
	if err := pnpmCheckURL(key, val, line); err != nil {
		return err
	}
	switch key {
	case "tarball":
		e.tarball = pnpmURL{val, line}
	case "repo":
		e.repo = val
	case "url":
		e.url = pnpmURL{val, line}
	}
	return nil
}

// setVariantLine reads one line of the variants of a block resolution.
func (e *pnpmEntry) setVariantLine(t string, line int) error {
	for t == "-" || strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "-\t") {
		t = pnpmTrim(t[1:])
	}
	if t == "" || t[0] == '#' {
		return nil
	}
	if strings.IndexByte("{[&*!", t[0]) >= 0 {
		return e.setVariant("", t, line)
	}
	key, val, err := pnpmKeyValue(t)
	if err != nil {
		return pnpmErr(line, "variants: "+err.Error())
	}
	return e.setVariant(key, val, line)
}

// setVariant reads one field of the variants of a variations resolution, at
// any depth. pnpm fetches the url, tarball, or repo of the variant that
// matches the platform, so every one of them is kept. key is decoded; raw is
// the value as written.
func (e *pnpmEntry) setVariant(key, raw string, line int) error {
	if raw != "" && strings.IndexByte("&*!", raw[0]) >= 0 {
		// An alias could bring in a resolution written anywhere in the file.
		return pnpmErr(line, "unsupported "+pnpmIndicator(raw)+" in variants")
	}
	if raw == "" || (raw[0] != '{' && raw[0] != '[') {
		return e.addVariant(key, raw, line)
	}
	pairs, closed, err := pnpmFlowMap(raw)
	if err != nil || !closed {
		return pnpmErr(line, "unsupported variants")
	}
	for _, p := range pairs {
		at := line + strings.Count(raw[:p.off], "\n")
		k, err := pnpmScalar(p.key)
		if err != nil || k == "" || k == "<<" {
			return pnpmErr(at, "unsupported key in variants")
		}
		if err := e.addVariant(k, p.val, at); err != nil {
			return err
		}
	}
	return nil
}

// addVariant keeps the value of a variants field that holds a URL.
func (e *pnpmEntry) addVariant(key, raw string, line int) error {
	switch key {
	case "url", "tarball", "repo":
	default:
		return nil
	}
	val, err := pnpmScalar(raw)
	if err != nil {
		return pnpmErr(line, "variants "+key+": "+err.Error())
	}
	if pnpmNull(raw, val) {
		return pnpmErr(line, "resolution "+key+" is null")
	}
	if err := pnpmCheckURL(key, val, line); err != nil {
		return err
	}
	e.variants = append(e.variants, pnpmURL{val, line})
	return nil
}

// pnpmCheckURL refuses a resolution URL the source audit would not read as
// pnpm does.
func pnpmCheckURL(key, val string, line int) error {
	// The URL on a line of its own would go unread: refuse it.
	if val == "" {
		return pnpmErr(line, "resolution "+key+" has no value on its line")
	}
	if !pnpmURLReadable(key, val) {
		return pnpmErr(line, "resolution "+key+" is not a URL the audit can read")
	}
	return nil
}

// pnpmRegistryURL reports whether v is an http(s) registry URL whose host the
// source audit reads as pnpm does. pnpm appends the package path to it, so
// "http:host" would reach a host too: only "http(s)://host…" is accepted.
func pnpmRegistryURL(v string) bool {
	switch pnpmScheme(v) {
	case "http", "https":
		return pnpmURLReadable("registry", v)
	}
	return false
}

// setFlow applies a resolution flow mapping that starts on line and may span
// lines joined with "\n". open is true while its closing brace is not read.
func (e *pnpmEntry) setFlow(text string, line int) (open bool, err error) {
	pairs, closed, err := pnpmFlowMap(text)
	if err != nil {
		return false, pnpmErr(line, "resolution: "+err.Error())
	}
	if !closed {
		return true, nil
	}
	for _, p := range pairs {
		if p.depth > 1 {
			continue // part of the value of a pair above
		}
		at := line + strings.Count(text[:p.off], "\n")
		key, err := pnpmScalar(p.key)
		if err != nil || key == "" || key == "<<" {
			return false, pnpmErr(at, "unsupported resolution key")
		}
		if key == "variants" {
			at = line + strings.Count(text[:p.valOff], "\n")
		}
		if err := e.setResolution(key, p.val, at); err != nil {
			return false, err
		}
	}
	return false, nil
}

// resolved turns the entry into what pnpm installs from it.
func (e *pnpmEntry) resolved(major int) ([]Resolved, error) {
	name, version, err := e.identity(major)
	if err != nil {
		return nil, err
	}
	r := Resolved{Name: name, Version: version, Line: e.keyLine}
	// pnpm picks the fetcher by type alone and ignores the fields of any
	// other. With no type it fetches the tarball, or the package from the
	// configured registry: a directory field alone does not make it local.
	switch e.resType {
	case "":
		if e.tarball.val != "" {
			r.URL, r.Line = e.tarball.val, e.tarball.line
		}
		// pnpm before 8 downloads from the registry field when the entry has
		// one: the package by name and version, or the tarball when it is a
		// path. Later versions ignore the field, and none reads it in a 9.x
		// lockfile.
		if major < 9 && e.registry.val != "" && pnpmScheme(e.tarball.val) == "" {
			if !pnpmRegistryURL(e.registry.val) {
				return nil, pnpmErr(e.registry.line, "resolution registry is not a URL the audit can read")
			}
			r.URL, r.Line = e.registry.val, e.registry.line
		}
	case "git":
		if e.repo != "" {
			r.URL, r.Line = e.repo, e.resLine
		}
	case "directory":
		r.Local = true
	case "binary":
		if e.url.val == "" {
			return nil, pnpmErr(e.resLine, "binary resolution without a url")
		}
		r.URL, r.Line = e.url.val, e.url.line
	case "variations":
		if len(e.variants) == 0 {
			return nil, pnpmErr(e.resLine, "variations resolution without a url")
		}
		// A runtime lists a URL for each platform, most of them on one host:
		// one entry for each host is enough for the source audit.
		var out []Resolved
		seen := map[string]struct{}{}
		for _, u := range e.variants {
			k, ok := Host(u.val)
			if !ok {
				k = "\x00" + u.val // not a registry URL: keep each one
			}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			v := r
			v.URL, v.Line = u.val, u.line
			out = append(out, v)
		}
		return out, nil
	default:
		// A custom resolution is fetched by the project's own pnpmfile.
		return nil, pnpmErr(e.resLine, "unsupported resolution type")
	}
	return []Resolved{r}, nil
}

// identity returns the name and version pnpm installs the entry under. They
// come from the key; the name and version fields stand in where the key has
// none (keys of non-registry packages before 9.x, URL and git versions).
// pnpm writes no field the key already answers, and its versions disagree on
// which of the two wins, so a field that contradicts the key is an error.
func (e *pnpmEntry) identity(major int) (name, version string, err error) {
	name, version = pnpmKeyNameVersion(e.key, major)
	// With no type and no tarball, pnpm downloads the package from the
	// configured registry, at a URL built from the name and version.
	registry := e.resType == "" && e.tarball.val == ""
	if major < 9 {
		hostKey := !strings.HasPrefix(e.key, "/")
		switch {
		case hostKey && registry, !hostKey && name == "":
			// A key with a host ("github.com/…", "file:…") on a registry
			// package, or a registry key pnpm cannot split: pnpm 8 and 9
			// build different registry URLs from these, when they build one.
			return "", "", pnpmErr(e.keyLine, "unsupported package key")
		case hostKey && e.name != "":
			// An entry fetched another way goes by its fields.
			return e.name, e.version, nil
		}
	}
	switch {
	case name == "":
		name = e.name
	case e.name != "" && e.name != name:
		return "", "", pnpmErr(e.nameAt, "name does not match the package key")
	}
	switch {
	case version == "":
		version = e.version
	case e.version != "" && e.version != version:
		return "", "", pnpmErr(e.versionAt, "version does not match the package key")
	}
	if name == "" {
		// pnpm still reads the entry; its resolution must not go unseen.
		return "", "", pnpmErr(e.keyLine, "package entry without a name")
	}
	if registry {
		// pnpm writes the name and version into the registry URL as they are,
		// where a slash, "..", "?", "%", or a tab would name another package.
		if !pnpmRegistryName(name) {
			return "", "", pnpmErr(e.keyLine, "package name is not a registry name")
		}
		if !pnpmRegistryVersion(version) {
			return "", "", pnpmErr(e.keyLine, "package version is not a registry version")
		}
		// The tarball of "1.2.3+build" is the one of "1.2.3".
		if i := strings.IndexByte(version, '+'); i >= 0 {
			version = version[:i]
		}
	}
	return name, version, nil
}

// pnpmRegistryName reports whether name is an npm package name: an optional
// "@scope/" and a name, each of URL-safe characters and not a dot segment.
func pnpmRegistryName(name string) bool {
	if strings.HasPrefix(name, "@") {
		scope, rest, ok := strings.Cut(name[1:], "/")
		if !ok || !pnpmNamePart(scope) {
			return false
		}
		name = rest
	}
	return pnpmNamePart(name)
}

func pnpmNamePart(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !pnpmAlnum(s[i]) && strings.IndexByte("-_.!~*'()", s[i]) < 0 {
			return false
		}
	}
	return true
}

// pnpmRegistryVersion reports whether a version holds only the characters of
// a semantic version. An empty one is a version the lockfile does not state.
func pnpmRegistryVersion(v string) bool {
	for i := 0; i < len(v); i++ {
		if !pnpmAlnum(v[i]) && strings.IndexByte(".-+", v[i]) < 0 {
			return false
		}
	}
	return true
}

func pnpmAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// pnpmKeyNameVersion splits a packages key into the name and version pnpm
// reads from it.
//
//	9.x  "@scope/name@1.2.3", "name@1.2.3(peer@1.0.0)", "name@https://…"
//	6.x  "/@scope/name@1.2.3(peer@1.0.0)"
//	5.x  "/@scope/name/1.2.3_peer@1.0.0"
//
// In 9.x a version that is a URL or a path is dropped. Before 9.x pnpm reads
// a key as host/name/version, the host of a registry key being empty: a key
// of another kind ("github.com/…", "file:…") yields a name and version only
// when a version follows its second part, and those entries have name and
// version fields instead.
func pnpmKeyNameVersion(key string, major int) (name, version string) {
	if major >= 9 {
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
	if major >= 6 {
		key = pnpmKeyV6ToV5(key)
	}
	parts := strings.Split(key, "/")[1:] // without the host
	if len(parts) == 0 {
		return "", ""
	}
	name, parts = parts[0], parts[1:]
	if strings.HasPrefix(name, "@") && len(parts) > 0 {
		name, parts = name+"/"+parts[0], parts[1:]
	}
	version = strings.Join(parts, "/")
	// A peers suffix follows "_" or, since pnpm 8, "(".
	if i := strings.IndexAny(version, "_("); i >= 0 {
		version = version[:i]
	}
	if !pnpmSemver(version) {
		return "", ""
	}
	return name, version
}

// pnpmKeyV6ToV5 turns a 6.x key into the 5.x form pnpm 8 parses it in: the
// "@" before the version becomes a "/".
func pnpmKeyV6ToV5(key string) string {
	if len(key) < 3 || !strings.Contains(key[2:], "@") || strings.HasPrefix(key, "file:") {
		return key
	}
	from := 1
	if i := strings.Index(key, "/@"); i >= 0 {
		from = i + 2
	}
	at := strings.IndexByte(key[from:], '@')
	if at >= 0 {
		at += from
	}
	if strings.Contains(key, "(") && at > pnpmPeersIndex(key) {
		return key
	}
	if at < 0 {
		return "/" + key
	}
	return key[:at] + "/" + key[at+1:]
}

// pnpmPeersIndex returns where the peers suffix of a key starts (the run of
// "(…)" groups it ends with), or -1.
func pnpmPeersIndex(key string) int {
	if !strings.HasSuffix(key, ")") {
		return -1
	}
	open := 1
	for i := len(key) - 2; i >= 0; i-- {
		switch {
		case key[i] == '(':
			open--
		case key[i] == ')':
			open++
		case open == 0:
			return i + 1
		}
	}
	return -1
}

// pnpmSemver reports whether pnpm may read v as a version: "1.2.3", with an
// optional "v", pre-release, and build metadata, and white space around it.
// It accepts a little more than pnpm does, so no key pnpm splits is missed.
func pnpmSemver(v string) bool {
	v = strings.TrimFunc(v, func(r rune) bool { return unicode.IsSpace(r) || r == 0xFEFF })
	v = strings.TrimPrefix(v, "v")
	for i := 0; i < 3; i++ {
		n := 0
		for n < len(v) && v[n] >= '0' && v[n] <= '9' {
			n++
		}
		if n == 0 || (i < 2 && (n == len(v) || v[n] != '.')) {
			return false
		}
		v = v[n:]
		if i < 2 {
			v = v[1:]
		}
	}
	if v == "" {
		return true
	}
	return (v[0] == '-' || v[0] == '+') && pnpmRegistryVersion(v)
}

// pnpmEntryKey splits a "  key:" line into the decoded key and the inline
// value of a "  key: {}" line.
func pnpmEntryKey(trimmed string) (key, inline string, err error) {
	raw := strings.TrimSuffix(trimmed, ":")
	if raw == trimmed {
		i := pnpmValueSep(trimmed)
		if i <= 0 {
			return "", "", errors.New("unexpected line")
		}
		raw, inline = trimmed[:i], pnpmTrim(trimmed[i+2:])
	}
	key, err = pnpmScalar(raw)
	if err == nil && key == "" {
		err = errors.New("empty key")
	}
	return key, inline, err
}

// pnpmKeyValue splits a "key: value" line into the decoded key and the value
// as written. Keys other than plain or quoted scalars (merge keys, explicit
// keys, aliases) are errors.
func pnpmKeyValue(line string) (key, val string, err error) {
	raw, val, ok := strings.Cut(line, ":")
	if !ok {
		return "", "", errors.New("unexpected line")
	}
	key, err = pnpmScalar(raw)
	if err != nil || key == "" || key == "<<" {
		return "", "", errors.New("unsupported key")
	}
	return key, pnpmTrim(val), nil
}

// pnpmPair is one "key: value" of a flow collection. off is where the key
// starts and valOff where the value does; depth is 1 for the pairs of the
// outermost collection.
type pnpmPair struct {
	key, val string
	off      int
	valOff   int
	depth    int
}

// pnpmFlowMap parses a flow mapping such as "{integrity: sha512-…, tarball:
// https://…}", whose lines may be joined with "\n". It returns the pairs of
// every collection in it, the nested ones before the pair that holds them.
// closed is false when s ends before the closing brace. Commas and braces in
// quoted scalars do not split pairs, and "# comments" are dropped.
func pnpmFlowMap(s string) (pairs []pnpmPair, closed bool, err error) {
	b := []byte(s)
	var from []int // where the current item of each open collection starts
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
		case (c == '\'' || c == '"') && i > 0 && b[i-1] == ':':
			// YAML reads a quote right after ':' as part of a plain scalar
			// unless the key is quoted; pnpm never writes either.
			return nil, false, errors.New("quoted value joined to its key")
		case (c == '\'' || c == '"') && pnpmScalarStart(b, i):
			quote = c
		case c != '{' && c != '[' && pnpmScalarStart(b, i) && pnpmIndicator(string(b[i:])) != "":
			// Anchors, tags, aliases, and explicit keys change where a value
			// starts; pnpm writes none of them.
			return nil, false, errors.New("unsupported " + pnpmIndicator(string(b[i:])) + " in a flow collection")
		case c == '{' || c == '[':
			from = append(from, i+1)
		case (c == '}' || c == ']') && len(from) > 0:
			d := len(from)
			pairs = pnpmAddPair(pairs, b, from[d-1], i, d)
			from = from[:d-1]
			if d == 1 {
				return pairs, true, nil
			}
		case c == ',' && len(from) > 0:
			d := len(from)
			pairs = pnpmAddPair(pairs, b, from[d-1], i, d)
			from[d-1] = i + 1
		}
	}
	return nil, false, nil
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

// pnpmPairSep returns the index of the ':' that ends the key of a flow pair,
// or -1 for a key with no value. After a quoted key it may follow at once;
// after a plain one it is the first ':' followed by white space or the end,
// as "directory:." is a key of its own to YAML.
func pnpmPairSep(part string) int {
	i := len(part) - len(strings.TrimLeft(part, " \t\n"))
	if i < len(part) && (part[i] == '"' || part[i] == '\'') {
		end := pnpmQuoteEnd(part[i:])
		if end < 0 {
			return -1
		}
		j := i + end
		for j < len(part) && strings.IndexByte(" \t\n", part[j]) >= 0 {
			j++
		}
		if j < len(part) && part[j] == ':' {
			return j
		}
		return -1
	}
	for j := i; j < len(part); j++ {
		if part[j] == ':' && (j+1 == len(part) || strings.IndexByte(" \t\n", part[j+1]) >= 0) {
			return j
		}
	}
	return -1
}

// pnpmAddPair appends the "key: value" in b[from:to], both as written. An item
// that is a collection itself has no key: its pairs are added on their own.
func pnpmAddPair(pairs []pnpmPair, b []byte, from, to, depth int) []pnpmPair {
	part := string(b[from:to])
	if lead := strings.TrimLeft(part, " \t\n"); lead != "" && (lead[0] == '{' || lead[0] == '[') {
		return pairs
	}
	sep := pnpmPairSep(part)
	if sep < 0 {
		return pairs
	}
	k, v := part[:sep], part[sep+1:]
	key := pnpmTrim(k)
	if key == "" {
		return pairs
	}
	return append(pairs, pnpmPair{
		key:    key,
		val:    pnpmTrim(v),
		off:    from + strings.Index(part, key),
		valOff: to - len(strings.TrimLeft(v, " \t\n")),
		depth:  depth,
	})
}

func pnpmMajor(val string) (int, bool) {
	v, err := pnpmScalar(val)
	if err != nil {
		return 0, false
	}
	if i := strings.IndexByte(v, '.'); i >= 0 {
		v = v[:i]
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
}

// pnpmNull reports whether a value is a YAML null, which pnpm reads as a
// missing field: one of the plain scalars "~", "null", "Null", "NULL". raw
// is the value as written and val the scalar decoded from it.
func pnpmNull(raw, val string) bool {
	if raw = pnpmTrim(raw); raw != "" && (raw[0] == '\'' || raw[0] == '"') {
		return false
	}
	switch val {
	case "~", "null", "Null", "NULL":
		return true
	}
	return false
}

// pnpmScalar decodes one YAML scalar: plain, 'single' or "double" quoted,
// optionally followed by a "# comment", and folded where it spans lines.
// Block scalars (| >), anchors, aliases, tags and collections are errors, as
// their value would be misread. Errors never quote the value, which may hold
// credentials.
func pnpmScalar(s string) (string, error) {
	s = pnpmTrim(s)
	if s == "" || s[0] == '#' {
		return "", nil
	}
	switch s[0] {
	case '\'':
		return pnpmSingleQuoted(s)
	case '"':
		return pnpmDoubleQuoted(s)
	}
	if kind := pnpmIndicator(s); kind != "" {
		return "", errors.New("unsupported " + kind)
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '#' && (s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == '\n') {
			s = pnpmTrim(s[:i])
			break
		}
	}
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			b, i = pnpmFold(b, s, i)
			continue
		}
		b = append(b, s[i])
	}
	return string(b), nil
}

// pnpmIndicator names the YAML construct a plain value starts with, or "".
func pnpmIndicator(s string) string {
	switch s[0] {
	case '|', '>':
		return "block scalar"
	case '&':
		return "anchor"
	case '*':
		return "alias"
	case '!':
		return "tag"
	case '{', '[':
		return "collection"
	case '%', '@', '`':
		return "reserved indicator"
	}
	if len(s) > 1 && strings.IndexByte("-?:", s[0]) >= 0 && strings.IndexByte(" \t\n", s[1]) >= 0 {
		return "indicator"
	}
	return ""
}

// pnpmFold folds the line break at s[i] as YAML does: blanks around it go,
// and it becomes a space, or a newline for each empty line that follows. It
// returns the index of the last byte it read.
func pnpmFold(b []byte, s string, i int) ([]byte, int) {
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	breaks := 0
	for ; i < len(s) && strings.IndexByte(" \t\n", s[i]) >= 0; i++ {
		if s[i] == '\n' {
			breaks++
		}
	}
	if breaks == 1 {
		b = append(b, ' ')
	} else {
		b = append(b, strings.Repeat("\n", breaks-1)...)
	}
	return b, i - 1
}

func pnpmSingleQuoted(s string) (string, error) {
	var b []byte
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '\n':
			b, i = pnpmFold(b, s, i)
		case s[i] != '\'':
			b = append(b, s[i])
		case i+1 < len(s) && s[i+1] == '\'':
			b = append(b, '\'') // '' is an escaped quote
			i++
		default:
			return string(b), pnpmAfterQuote(s[i+1:])
		}
	}
	return "", errors.New("unterminated quoted value")
}

// pnpmEscapes are YAML's single-character escapes in double-quoted scalars.
var pnpmEscapes = map[byte]string{
	'0': "\x00", 'a': "\a", 'b': "\b", 't': "\t", '\t': "\t", 'n': "\n",
	'v': "\v", 'f': "\f", 'r': "\r", 'e': "\x1b", ' ': " ", '"': `"`,
	'/': "/", '\\': `\`, 'N': "\u0085", '_': "\u00a0", 'L': "\u2028",
	'P': "\u2029",
}

func pnpmDoubleQuoted(s string) (string, error) {
	var b []byte
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			return string(b), pnpmAfterQuote(s[i+1:])
		case '\n':
			b, i = pnpmFold(b, s, i)
			continue
		case '\\':
		default:
			b = append(b, s[i])
			continue
		}
		i++
		if i == len(s) {
			break
		}
		if s[i] == '\n' {
			// An escaped line break joins the lines without a space.
			for i+1 < len(s) && strings.IndexByte(" \t\n", s[i+1]) >= 0 {
				i++
			}
			continue
		}
		if r, ok := pnpmEscapes[s[i]]; ok {
			b = append(b, r...)
			continue
		}
		n := 0
		switch s[i] {
		case 'x':
			n = 2
		case 'u':
			n = 4
		case 'U':
			n = 8
		}
		if n == 0 || i+n >= len(s) {
			return "", errors.New("unsupported escape")
		}
		r, err := strconv.ParseUint(s[i+1:i+1+n], 16, 32)
		if err != nil || r > utf8.MaxRune {
			return "", errors.New("unsupported escape")
		}
		b = utf8.AppendRune(b, rune(r))
		i += n
	}
	return "", errors.New("unterminated quoted value")
}

// pnpmAfterQuote accepts what may follow a closing quote: nothing, or a
// comment.
func pnpmAfterQuote(rest string) error {
	r := strings.TrimLeft(rest, " \t\n")
	if r == "" || (r[0] == '#' && len(r) < len(rest)) {
		return nil
	}
	return errors.New("unexpected text after quoted value")
}

// pnpmTrim trims YAML white space (spaces, tabs, and the line breaks of
// joined lines). Unicode spaces are content to YAML and are kept.
func pnpmTrim(s string) string {
	return strings.Trim(s, " \t\n")
}

// pnpmValueSep returns the index of the first ":" that YAML reads as the end
// of a key: one followed by a space or a tab. It returns -1 if there is none.
func pnpmValueSep(s string) int {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == ':' && (s[i+1] == ' ' || s[i+1] == '\t') {
			return i
		}
	}
	return -1
}

// pnpmLineValue returns the value of a "key: value" or "- value" line, the
// line itself when it starts with a value rather than a key (a value on the
// line after its key), or "" when it is a key with no value.
func pnpmLineValue(t string) string {
	for t == "-" || strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "-\t") {
		t = pnpmTrim(t[1:])
	}
	v := pnpmSkipProperties(t)
	if v == "" {
		return t
	}
	switch v[0] {
	case '{', '[', '|', '>':
		return t
	case '\'', '"':
		end := pnpmQuoteEnd(v)
		if end < 0 {
			return t
		}
		rest := strings.TrimLeft(v[end:], " \t")
		switch {
		case rest == ":":
			return ""
		case strings.HasPrefix(rest, ": ") || strings.HasPrefix(rest, ":\t"):
			return pnpmTrim(rest[2:])
		}
		return t
	}
	if j := pnpmValueSep(t); j >= 0 {
		return pnpmTrim(t[j+2:])
	}
	return ""
}

// pnpmQuoteEnd returns the index just past the quoted scalar s starts with,
// or -1 when it does not close on the line.
func pnpmQuoteEnd(s string) int {
	q := s[0]
	for i := 1; i < len(s); i++ {
		switch {
		case q == '"' && s[i] == '\\':
			i++
		case q == '\'' && s[i] == '\'' && i+1 < len(s) && s[i+1] == '\'':
			i++
		case s[i] == q:
			return i + 1
		}
	}
	return -1
}

// pnpmSkipProperties drops a leading anchor or tag from a value.
func pnpmSkipProperties(v string) string {
	for v != "" && (v[0] == '&' || v[0] == '!') {
		i := strings.IndexAny(v, " \t")
		if i < 0 {
			return ""
		}
		v = strings.TrimLeft(v[i:], " \t")
	}
	return v
}

// pnpmValueOpen reports whether a value starts a quoted scalar or flow
// collection that does not close on its line.
func pnpmValueOpen(v string) (bool, error) {
	v = pnpmSkipProperties(v)
	if v == "" {
		return false, nil
	}
	switch v[0] {
	case '\'', '"':
		return pnpmQuoteEnd(v) < 0, nil
	case '{', '[':
		_, closed, err := pnpmFlowMap(v)
		return !closed, err
	}
	return false, nil
}

// pnpmBlockScalar reports whether a value starts a block scalar (| or >).
func pnpmBlockScalar(v string) bool {
	v = pnpmSkipProperties(v)
	return v != "" && (v[0] == '|' || v[0] == '>')
}

// pnpmIsResolution reports whether a field line is the resolution field.
func pnpmIsResolution(line string) bool {
	key, _, err := pnpmKeyValue(line)
	return err == nil && key == "resolution"
}

// pnpmURLReadable reports whether the source audit reads a resolution URL as
// pnpm does.
//
// pnpm resolves a tarball against the registry URL with the WHATWG URL
// parser: a path stays on the configured registry, but "//host/…" names
// another host, tabs and line breaks are dropped, white space around the
// value is trimmed, and a backslash counts as a slash. It fetches a url with
// the same parser. So only a path, a "file:" tarball, or an http(s) URL with
// a host that Host reads as pnpm does is accepted: pnpm writes nothing else.
//
// git reads a repo itself: only one that looks like a web URL has to parse.
func pnpmURLReadable(key, v string) bool {
	lower := strings.ToLower(v)
	// Any space, control, or invisible character, or a backslash (which URL
	// parsers disagree on), could make Host read another URL than pnpm does.
	unclear := strings.IndexFunc(v, func(r rune) bool {
		return r == '\\' || unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) >= 0
	if key == "repo" {
		if skippedURL(lower) {
			return true
		}
		if !strings.Contains(lower, "://") && !strings.HasPrefix(lower, "http:") && !strings.HasPrefix(lower, "https:") {
			return true // a path or git shorthand, not a web URL
		}
		return !unclear && pnpmPlainHost(v)
	}
	if strings.HasPrefix(v, "file:") {
		return true // a local tarball, to pnpm too
	}
	if unclear || strings.HasPrefix(v, "//") {
		return false
	}
	switch pnpmScheme(v) {
	case "":
		return true // a path on the configured registry
	case "http", "https":
		return pnpmPlainHost(v)
	}
	return true // not a scheme pnpm can download from
}

// pnpmPlainHost reports whether Host reads the host of a URL and it is plain
// ASCII with no percent-escape. A client maps any other host before it
// connects (IDNA, percent-decoding) and Host does not, so the two could name
// different hosts.
func pnpmPlainHost(v string) bool {
	if _, ok := Host(v); !ok {
		return false
	}
	u, err := url.Parse(v)
	if err != nil {
		return false
	}
	for _, r := range u.Hostname() {
		if r == '%' || r >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// pnpmScheme returns the lowercased URL scheme v starts with, or "" when it
// starts with none: a letter, then letters, digits, "+", "-", or ".", up to
// the first ":".
func pnpmScheme(v string) string {
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		case i > 0 && c == ':':
			return strings.ToLower(v[:i])
		default:
			return ""
		}
	}
	return ""
}
