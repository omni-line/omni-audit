package lockfile

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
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
// span lines and quoted, escaped, or commented values. Anything else (other
// indentation, an inline entry, a resolution that is not a mapping or never
// closes, a URL on its own line or in a block scalar, anchors, aliases, tags,
// merge keys, an unreadable lockfileVersion) is an error, so the lockfile is
// reported instead of leaving a package out of the audit.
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

		inPackages bool
		inEntry    bool
		inFields   bool // the entry has had a field line
		inResBlock bool
		resIndent  int  // indentation of the block resolution's fields
		inScalar   bool // the last field was name or version
		e          pnpmEntry

		flow     string // a resolution flow mapping still open
		flowLine int

		blockIndent = -1 // indentation of the line that opened a block scalar
	)
	flush := func() error {
		if !inEntry {
			return nil
		}
		inEntry, inFields, inResBlock = false, false, false
		r, ok := e.resolved(major)
		if !ok {
			// pnpm still reads the entry; its resolution must not go unseen.
			return pnpmErr(e.keyLine, "package entry without a name")
		}
		// A file: dependency and a registry package may share name and
		// version: keep both, or the registry one skips the audit.
		k := r.Name + "@" + r.Version + "\x00" + r.URL + "\x00" + strconv.FormatBool(r.Local)
		if _, dup := seen[k]; dup {
			return nil
		}
		seen[k] = struct{}{}
		out = append(out, r)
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
		resolution := inPackages && inEntry && indent == 4 && pnpmIsResolution(trimmed)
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
			inPackages = false
			if trimmed == "---" {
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
				major = m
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
			if err := flush(); err != nil {
				return nil, err
			}
			key, inline, err := pnpmEntryKey(trimmed)
			if err != nil || (inline != "" && inline != "{}" && !strings.HasPrefix(inline, "#")) {
				return nil, pnpmErr(lineNo, "unsupported package entry")
			}
			inEntry = true
			e = pnpmEntry{key: key, keyLine: lineNo}
		case indent == 4 && inEntry:
			inFields, inResBlock, resIndent, inScalar = true, false, 0, false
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
				if key == "name" {
					e.name = v
				} else {
					e.version = v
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
			if indent != resIndent {
				return nil, pnpmErr(lineNo, "resolution value continues on the next line")
			}
			key, val, err := pnpmKeyValue(trimmed)
			if err != nil {
				return nil, pnpmErr(lineNo, err.Error())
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
	return out, nil
}

// Limits for a resolution flow mapping that spans lines.
const (
	pnpmMaxFlowLines = 32
	pnpmMaxFlowBytes = 16 << 10
)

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

// setResolution records one resolution field. key is decoded; raw is the value
// as written.
func (e *pnpmEntry) setResolution(key, raw string, line int) error {
	switch key {
	case "tarball", "repo", "type", "directory":
	default:
		return nil // integrity, commit, path: not part of the source audit
	}
	val, err := pnpmScalar(raw)
	if err != nil {
		return pnpmErr(line, "resolution "+key+": "+err.Error())
	}
	switch key {
	case "tarball", "repo":
		// The URL on a line of its own would go unread: refuse it.
		if val == "" {
			return pnpmErr(line, "resolution "+key+" has no value on its line")
		}
		if !pnpmURLReadable(val) {
			return pnpmErr(line, "resolution "+key+" is not a URL the audit can read")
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
	pairs, closed, err := pnpmFlowMap(text)
	if err != nil {
		return false, pnpmErr(line, "resolution: "+err.Error())
	}
	if !closed {
		return true, nil
	}
	for _, p := range pairs {
		at := line + strings.Count(text[:p.off], "\n")
		key, err := pnpmScalar(p.key)
		if err != nil || key == "" || key == "<<" {
			return false, pnpmErr(at, "unsupported resolution key")
		}
		if err := e.setResolution(key, p.val, at); err != nil {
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
	// pnpm picks the fetcher by type, and with none it fetches the tarball,
	// even next to a directory: an entry with a URL is never local.
	switch {
	case e.resType == "git" && e.repo != "":
		r.URL = e.repo
		r.Line = e.resLine
	case e.tarball != "":
		r.URL = e.tarball
		r.Line = e.tarballAt
	case e.directory || e.resType == "directory":
		r.Local = true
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

// pnpmPair is one "key: value" of a flow mapping; off is where the key starts.
type pnpmPair struct {
	key, val string
	off      int
}

// pnpmFlowMap parses a flow mapping such as "{integrity: sha512-…, tarball:
// https://…}", whose lines may be joined with "\n". closed is false when s
// ends before the closing brace. Commas and braces in quoted scalars or nested
// collections do not split pairs, and "# comments" are dropped.
func pnpmFlowMap(s string) (pairs []pnpmPair, closed bool, err error) {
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
			depth++
			if depth == 1 {
				from = i + 1
			}
		case c == '}' || c == ']':
			depth--
			if depth == 0 {
				return pnpmAddPair(pairs, b, from, i), true, nil
			}
		case c == ',' && depth == 1:
			pairs = pnpmAddPair(pairs, b, from, i)
			from = i + 1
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

// pnpmAddPair appends the "key: value" in b[from:to], both as written.
func pnpmAddPair(pairs []pnpmPair, b []byte, from, to int) []pnpmPair {
	part := string(b[from:to])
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
		key: key,
		val: pnpmTrim(v),
		off: from + strings.Index(part, key),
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

// pnpmURLReadable reports whether the source audit can read a resolution URL.
// A web URL that does not parse, or holds whitespace or a backslash (which
// URL parsers disagree on), would otherwise be skipped without a warning.
func pnpmURLReadable(v string) bool {
	lower := strings.ToLower(v)
	if skippedURL(lower) {
		return true
	}
	if !strings.Contains(lower, "://") && !strings.HasPrefix(lower, "http:") && !strings.HasPrefix(lower, "https:") {
		return true // a path or git shorthand, not a registry URL
	}
	// Host trims spaces and parses what is left: any space, control, or
	// invisible character would make it read another URL than pnpm does.
	if strings.IndexFunc(v, func(r rune) bool {
		return r == '\\' || unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) >= 0 {
		return false
	}
	_, ok := Host(v)
	return ok
}
