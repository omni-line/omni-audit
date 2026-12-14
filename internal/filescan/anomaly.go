package filescan

import (
	"math"
	"path"
	"strings"
	"unicode/utf8"
)

// Disguise extensions that should not hold ELF/PE/Mach-O binaries.
var disguiseExts = map[string]struct{}{
	".jpg": {}, ".jpeg": {}, ".png": {}, ".gif": {}, ".bmp": {}, ".webp": {},
	".svg": {}, ".ico": {}, ".txt": {}, ".md": {}, ".csv": {}, ".json": {},
	".xml": {}, ".html": {}, ".htm": {}, ".css": {}, ".woff": {}, ".woff2": {},
	".ttf": {}, ".eot": {}, ".mp3": {}, ".mp4": {}, ".pdf": {}, ".doc": {},
	".docx": {}, ".xls": {}, ".xlsx": {},
}

// binaryDisguiseExts are formats where PHP/shell content is never legitimate
// (code samples in .md/.html/.txt are normal and must not be flagged).
var binaryDisguiseExts = map[string]struct{}{
	".jpg": {}, ".jpeg": {}, ".png": {}, ".gif": {}, ".bmp": {}, ".webp": {},
	".ico": {}, ".woff": {}, ".woff2": {}, ".ttf": {}, ".eot": {},
	".mp3": {}, ".mp4": {}, ".pdf": {}, ".doc": {}, ".docx": {}, ".xls": {}, ".xlsx": {},
}

// Source extensions checked for Trojan Source / invisible Unicode.
var sourceExts = map[string]struct{}{
	".go": {}, ".py": {}, ".js": {}, ".mjs": {}, ".cjs": {}, ".ts": {}, ".tsx": {},
	".jsx": {}, ".php": {}, ".phtml": {}, ".rb": {}, ".java": {}, ".c": {}, ".h": {},
	".cpp": {}, ".cc": {}, ".cs": {}, ".rs": {}, ".swift": {}, ".kt": {}, ".scala": {},
	".sh": {}, ".bash": {}, ".zsh": {}, ".ps1": {}, ".yml": {}, ".yaml": {},
	".toml": {}, ".json": {}, ".xml": {}, ".html": {}, ".htm": {}, ".vue": {},
	".svelte": {},
}

// Bidirectional overrides and related isolates (Trojan Source, CVE-2021-42574).
var bidiRunes = map[rune]struct{}{
	'\u202A': {}, // LRE
	'\u202B': {}, // RLE
	'\u202C': {}, // PDF
	'\u202D': {}, // LRO
	'\u202E': {}, // RLO
	'\u2066': {}, // LRI
	'\u2067': {}, // RLI
	'\u2068': {}, // FSI
	'\u2069': {}, // PDI
}

// Suspicious zero-width characters. ZWNJ (U+200C) and ZWJ (U+200D) are omitted:
// they are required in Persian/Arabic text and in multi-codepoint emoji.
var zeroWidthRunes = map[rune]struct{}{
	'\u200B': {}, // ZERO WIDTH SPACE
	'\u2060': {}, // WORD JOINER
	'\uFEFF': {}, // BOM / ZWNBSP mid-file
}

var (
	magicELF   = []byte{0x7f, 'E', 'L', 'F'}
	magicMachO = [][]byte{
		{0xfe, 0xed, 0xfa, 0xce},
		{0xfe, 0xed, 0xfa, 0xcf},
		{0xce, 0xfa, 0xed, 0xfe},
		{0xcf, 0xfa, 0xed, 0xfe},
		{0xca, 0xfe, 0xba, 0xbe}, // fat
	}
	magicPE = []byte{'M', 'Z'}
)

const (
	entropyThreshold  = 5.5
	longLineThreshold = 500
	minEntropyBytes   = 64
	maxEntropySample  = 64 << 10
)

func matchAnomalies(rel string, data []byte, opts Options) []Hit {
	var hits []Hit
	if h := magicMismatch(rel, data); h != nil {
		hits = append(hits, *h)
	}
	if h := trojanSource(rel, data); h != nil {
		hits = append(hits, *h)
	}
	if !skipEntropy(rel, opts) {
		if h := entropySink(rel, data); h != nil {
			hits = append(hits, *h)
		}
	}
	return hits
}

func magicMismatch(rel string, data []byte) *Hit {
	ext := strings.ToLower(path.Ext(rel))
	if _, ok := disguiseExts[ext]; !ok {
		return nil
	}
	if len(data) < 4 {
		return nil
	}
	kind := ""
	switch {
	case hasPrefix(data, magicELF):
		kind = "ELF"
	case hasPrefix(data, magicPE):
		kind = "PE"
	case isMachO(data):
		kind = "Mach-O"
	case binaryDisguiseExt(ext) && looksLikePHP(data):
		kind = "PHP"
	case binaryDisguiseExt(ext) && looksLikeShell(data):
		kind = "shell"
	}
	if kind == "" {
		return nil
	}
	return &Hit{
		Kind:     KindMagicMismatch,
		Severity: SeverityHigh,
		Line:     1,
		Message:  Message(KindMagicMismatch) + ": " + kind + " content with " + ext + " extension",
		RuleID:   "magic:" + kind,
	}
}

func binaryDisguiseExt(ext string) bool {
	_, ok := binaryDisguiseExts[ext]
	return ok
}

func isMachO(data []byte) bool {
	for _, m := range magicMachO {
		if hasPrefix(data, m) {
			return true
		}
	}
	return false
}

func looksLikePHP(data []byte) bool {
	s := string(data)
	if len(s) > 512 {
		s = s[:512]
	}
	lower := strings.ToLower(s)
	return strings.Contains(lower, "<?php") || strings.HasPrefix(strings.TrimSpace(lower), "<?=")
}

func looksLikeShell(data []byte) bool {
	s := strings.TrimSpace(string(data))
	if len(s) > 256 {
		s = s[:256]
	}
	return strings.HasPrefix(s, "#!/bin/") || strings.HasPrefix(s, "#!/usr/bin/") ||
		strings.HasPrefix(s, "#! /bin/") || strings.HasPrefix(s, "#! /usr/bin/")
}

func trojanSource(rel string, data []byte) *Hit {
	ext := strings.ToLower(path.Ext(rel))
	if _, ok := sourceExts[ext]; !ok {
		return nil
	}
	if !utf8.Valid(data) {
		return nil // binary-ish; magic layer covers executables
	}
	// Zero-width in JSON values and .d.ts JSDoc/strings is ordinary; bidi still matters.
	skipZW := ext == ".json" || strings.HasSuffix(strings.ToLower(rel), ".d.ts")
	s := string(data)
	line := 1
	state := scanCode
	var quote rune
	i := 0
	byteIdx := 0
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == '\n' {
			line++
			if state == scanLineComment {
				state = scanCode
			}
			i += size
			byteIdx += size
			continue
		}
		switch state {
		case scanCode:
			switch r {
			case '/':
				if i+1 < len(s) {
					next := s[i+1]
					if next == '/' {
						state = scanLineComment
						i += 2
						byteIdx += 2
						continue
					}
					if next == '*' {
						state = scanBlockComment
						i += 2
						byteIdx += 2
						continue
					}
				}
			case '"', '\'', '`':
				state = scanString
				quote = r
			case '#':
				// Python / shell / ruby line comments.
				if ext == ".py" || ext == ".sh" || ext == ".bash" || ext == ".zsh" || ext == ".rb" {
					state = scanLineComment
				}
			}
		case scanString:
			if r == '\\' && i+size < len(s) {
				// Skip escaped next rune (keeps \" inside strings).
				_, escSize := utf8.DecodeRuneInString(s[i+size:])
				i += size + escSize
				byteIdx += size + escSize
				continue
			}
			if r == quote {
				state = scanCode
				quote = 0
			}
		case scanBlockComment:
			if r == '*' && i+size < len(s) && s[i+size] == '/' {
				state = scanCode
				i += size + 1
				byteIdx += size + 1
				continue
			}
		}

		if _, ok := bidiRunes[r]; ok {
			return &Hit{
				Kind:     KindTrojanSource,
				Severity: SeverityHigh,
				Line:     line,
				Message:  Message(KindTrojanSource),
				RuleID:   "bidi",
			}
		}
		if !skipZW && state == scanCode {
			if _, ok := zeroWidthRunes[r]; ok {
				if r == '\uFEFF' && byteIdx == 0 {
					i += size
					byteIdx += size
					continue
				}
				return &Hit{
					Kind:     KindTrojanSource,
					Severity: SeverityMedium,
					Line:     line,
					Message:  Message(KindTrojanSource),
					RuleID:   "zw",
				}
			}
		}
		i += size
		byteIdx += size
	}
	return nil
}

type scanState int

const (
	scanCode scanState = iota
	scanString
	scanLineComment
	scanBlockComment
)

func entropySink(rel string, data []byte) *Hit {
	lang := classifyLang(rel)
	if lang == langNone {
		return falseLangEntropy(rel)
	}
	if !utf8.Valid(data) {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	hasSink := false
	sinkLine := 0
	longOrHot := false
	hotLine := 0
	for i, line := range lines {
		n := i + 1
		if lineHasSink(line, lang) {
			hasSink = true
			if sinkLine == 0 {
				sinkLine = n
			}
		}
		trimmed := strings.TrimSpace(line)
		if len(trimmed) >= longLineThreshold {
			longOrHot = true
			if hotLine == 0 {
				hotLine = n
			}
			continue
		}
		if len(trimmed) >= minEntropyBytes && shannon(trimmed) >= entropyThreshold {
			longOrHot = true
			if hotLine == 0 {
				hotLine = n
			}
		}
	}
	if !hasSink || !longOrHot {
		return nil
	}
	line := sinkLine
	if line == 0 {
		line = hotLine
	}
	return &Hit{
		Kind:     KindHighEntropy,
		Severity: SeverityMedium,
		Line:     line,
		Message:  Message(KindHighEntropy),
	}
}

func falseLangEntropy(rel string) *Hit { return nil }

func lineHasSink(line string, lang fileLang) bool {
	switch lang {
	case langPHP:
		return rePHPSink.MatchString(line) || rePHPExec.MatchString(line)
	case langJS:
		return reJSDyn.MatchString(line) || reJSExec.MatchString(line)
	case langPy:
		return rePyDyn.MatchString(line) || rePyExec.MatchString(line)
	case langShell, langCI:
		return reShReverse.MatchString(line) || reShPipe.MatchString(line) ||
			strings.Contains(line, "eval ") || strings.Contains(line, "base64 ")
	default:
		return false
	}
}

func shannon(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	sample := s
	if len(sample) > maxEntropySample {
		sample = sample[:maxEntropySample]
	}
	var freq [256]int
	for i := 0; i < len(sample); i++ {
		freq[sample[i]]++
	}
	n := float64(len(sample))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func skipEntropy(rel string, opts Options) bool {
	base := strings.ToLower(path.Base(rel))
	if strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css") ||
		strings.HasSuffix(base, ".bundle.js") || strings.HasSuffix(base, ".bundle.css") {
		return true
	}
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
		"composer.lock", "poetry.lock", "go.sum", "cargo.lock", "gemfile.lock",
		"packages.lock.json":
		return true
	}
	lower := strings.ToLower(filepathToSlash(rel))
	for _, part := range strings.Split(lower, "/") {
		// Bundle/dependency trees are scanned for signatures and patterns, but
		// not for entropy (minified / generated noise).
		if part == "dist" || part == "build" || part == "vendor" || part == "node_modules" || part == "target" {
			return true
		}
		if opts.SkipEntropyDirs != nil {
			if _, ok := opts.SkipEntropyDirs[part]; ok {
				return true
			}
		}
	}
	return false
}

func hasPrefix(data, prefix []byte) bool {
	if len(data) < len(prefix) {
		return false
	}
	for i := range prefix {
		if data[i] != prefix[i] {
			return false
		}
	}
	return true
}
