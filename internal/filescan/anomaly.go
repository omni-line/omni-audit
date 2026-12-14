package filescan

import (
	"math"
	"path"
	"strings"
	"unicode"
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
	// Zero-width in JSON / .d.ts is almost always data or docs; bidi still matters.
	skipZW := ext == ".json" || strings.HasSuffix(strings.ToLower(rel), ".d.ts")
	runes := []rune(string(data))
	line := 1
	for i, r := range runes {
		if r == '\n' {
			line++
			continue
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
		if skipZW {
			continue
		}
		if _, ok := zeroWidthRunes[r]; !ok {
			continue
		}
		if i == 0 && r == '\uFEFF' {
			continue // leading BOM
		}
		// Attack shape: invisible char between identifier characters
		// (avoids string/comment tokenizer desync on regex / templates).
		if zwBetweenIdents(runes, i) {
			return &Hit{
				Kind:     KindTrojanSource,
				Severity: SeverityMedium,
				Line:     line,
				Message:  Message(KindTrojanSource),
				RuleID:   "zw",
			}
		}
	}
	return nil
}

func zwBetweenIdents(runes []rune, i int) bool {
	prev := prevNonZW(runes, i-1)
	next := nextNonZW(runes, i+1)
	return isIdentRune(prev) && isIdentRune(next)
}

func prevNonZW(runes []rune, i int) rune {
	for i >= 0 {
		if _, ok := zeroWidthRunes[runes[i]]; ok {
			i--
			continue
		}
		return runes[i]
	}
	return 0
}

func nextNonZW(runes []rune, i int) rune {
	for i < len(runes) {
		if _, ok := zeroWidthRunes[runes[i]]; ok {
			i++
			continue
		}
		return runes[i]
	}
	return 0
}

func isIdentRune(r rune) bool {
	if r == '_' || r == '$' {
		return true
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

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
