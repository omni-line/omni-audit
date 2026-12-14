package filescan

import (
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Correlation: short files are whole-file; longer files require complementary
// signals within correlateWindow lines. Matching is a single pass per line.
const (
	shortFileLines  = 50
	correlateWindow = 16
)

var (
	// PHP — preg_replace alone is not a sink; only the deprecated /e modifier is.
	rePHPSink   = regexp.MustCompile(`(?i)\b(?:eval|assert|create_function)\s*\(`)
	rePHPPregE  = regexp.MustCompile(`(?i)preg_replace\s*\(`)
	rePHPDecode = regexp.MustCompile(`(?i)\b(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|rawurldecode|convert_uudecode)\s*\(`)
	rePHPInput  = regexp.MustCompile(`(?i)\$_(?:GET|POST|REQUEST|COOKIE)\b`)
	rePHPExec   = regexp.MustCompile(`(?i)\b(?:system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec)\s*\(`)

	// JS / TS — require child_process or a non-method exec/spawn; plain \u escapes are not decoding.
	reJSDyn     = regexp.MustCompile(`(?:\beval\s*\(|new\s+Function\s*\(|(?:^|[^.\w])Function\s*\()`)
	reJSDecode  = regexp.MustCompile(`(?i)(?:\batob\s*\(|Buffer\.from\s*\([^)]*['"]base64['"])`)
	reJSDecode2 = regexp.MustCompile(`(?i)Buffer\.from\s*\(`)
	reJSExec    = regexp.MustCompile(`(?:child_process|require\s*\(\s*['"]child_process['"]\s*\)|(?:^|[^.\w])(?:exec(?:Sync|File)?|spawn(?:Sync)?)\s*\()`)
	reJSShell   = regexp.MustCompile(`(?i)(?:curl|wget|powershell|cmd(?:\.exe)?\s+/c|\|\s*(?:bash|sh)\b)`)
	reJSCred    = regexp.MustCompile(`(?i)(?:\.npmrc|\.git-credentials|\bid_rsa\b|(?:~|/|\\)\.ssh(?:/|\\|$)|(?:~|/|\\)\.aws(?:/|\\|$)|['"\x60](?:\./)?\.env['"\x60]|(?:~|/|\\)\.env\b|\b(?:NPM_TOKEN|NODE_AUTH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|GITHUB_TOKEN|GH_TOKEN)\b)`)
	// Credential exfil requires a read/env access, not a bare path mention in a deny-list.
	reJSRead = regexp.MustCompile(`(?i)(?:\breadFile(?:Sync)?\s*\(|\bcreateReadStream\s*\(|\bfs\.(?:promises\.)?|\brequire\s*\(\s*['"]fs(?:/promises)?['"]\s*\)|\bprocess\.env\s*[.\[]|\bDeno\.env\b|\bimport\s*\(\s*['"]node:fs)`)
	reJSNet  = regexp.MustCompile(`(?i)(?:https?://|\bfetch\s*\(|\bhttps?\.request\s*\(|\bhttp\.get\s*\(|\bnet\.connect\s*\(|\baxios\b|\bXMLHttpRequest\b)`)

	// Python
	rePyDyn    = regexp.MustCompile(`(?i)(?:\bexec\s*\(|\beval\s*\(|\bcompile\s*\()`)
	rePyDecode = regexp.MustCompile(`(?i)(?:base64\.b64decode|codecs\.decode|binascii\.a2b_base64|bytes\.fromhex)`)
	rePyExec   = regexp.MustCompile(`(?i)(?:os\.system\s*\(|os\.popen\s*\(|subprocess\.(?:call|run|Popen|check_output|check_call)\s*\(|pty\.spawn\s*\()`)
	rePyDown   = regexp.MustCompile(`(?i)(?:urllib\.request\.urlretrieve|urlopen\s*\(|requests\.(?:get|post)\s*\(|wget\s+|curl\s+)`)

	// Shell / reverse
	reShReverse = regexp.MustCompile(`(?i)(?:/dev/tcp/|\bnc\s+-[elp]|ncat\s+.*-e|\bbash\s+-i\b|\bsh\s+-i\b|pty\.spawn|socat\s+.*exec:|socat\s+TCP)`)
	reShPipe    = regexp.MustCompile(`(?i)(?:curl|wget)\b[^|\n]*\|\s*(?:bash|sh|python|perl|ruby)\b`)
	reShPSEnc   = regexp.MustCompile(`(?i)powershell(?:\.exe)?[^|\n]*-enc(?:odedcommand)?\b`)

	uploadDirs = []string{"uploads/", "upload/", "images/", "img/", "static/uploads/", "public/uploads/", "assets/uploads/"}
)

type fileLang int

const (
	langNone fileLang = iota
	langPHP
	langJS
	langPy
	langShell
	langCI
)

func matchPatterns(rel string, data []byte) []Hit {
	var hits []Hit
	if hit := uploadScriptHit(rel); hit != nil {
		hits = append(hits, *hit)
	}
	lang := classifyLang(rel)
	if lang == langNone && !isGitHook(rel) {
		return hits
	}
	if !utf8.Valid(data) {
		data = []byte(strings.ToValidUTF8(string(data), ""))
	}
	lines := strings.Split(string(data), "\n")
	hits = append(hits, correlatePatterns(rel, lines, lang)...)
	return hits
}

// phpPregReplaceE reports whether line uses preg_replace with the /e modifier
// after the closing delimiter (not a pattern body that merely ends in "e").
func phpPregReplaceE(line string) bool {
	loc := rePHPPregE.FindStringIndex(line)
	if loc == nil {
		return false
	}
	rest := line[loc[1]:]
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" {
		return false
	}
	quote := rest[0]
	if quote != '\'' && quote != '"' {
		return false
	}
	pat, ok := readQuoted(rest)
	if !ok {
		return false
	}
	return patternHasEModifier(pat)
}

func readQuoted(s string) (string, bool) {
	if len(s) < 2 {
		return "", false
	}
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			next := s[i+1]
			if q == '\'' {
				// PHP single-quoted: only \\ and \' are escapes.
				if next == '\\' || next == '\'' {
					b.WriteByte(next)
					i++
					continue
				}
				b.WriteByte(c)
				continue
			}
			b.WriteByte(next)
			i++
			continue
		}
		if c == q {
			return b.String(), true
		}
		b.WriteByte(c)
	}
	return "", false
}

var pregDelims = map[byte]byte{
	'(': ')', '{': '}', '[': ']', '<': '>',
}

func patternHasEModifier(pat string) bool {
	if len(pat) < 2 {
		return false
	}
	open := pat[0]
	close := open
	if c, ok := pregDelims[open]; ok {
		close = c
	}
	end := -1
	for i := 1; i < len(pat); i++ {
		if pat[i] != close {
			continue
		}
		bs := 0
		for j := i - 1; j >= 0 && pat[j] == '\\'; j-- {
			bs++
		}
		if bs%2 == 0 {
			end = i
		}
	}
	if end < 0 || end+1 >= len(pat) {
		return false
	}
	mods := strings.ToLower(pat[end+1:])
	return strings.ContainsRune(mods, 'e')
}

func classifyLang(rel string) fileLang {
	base := strings.ToLower(path.Base(rel))
	ext := strings.ToLower(path.Ext(base))
	switch ext {
	case ".php", ".phtml", ".phar":
		return langPHP
	case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx":
		return langJS
	case ".py":
		return langPy
	case ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd":
		return langShell
	case ".yml", ".yaml":
		if strings.Contains(rel, ".github/workflows/") {
			return langCI
		}
	}
	if isGitHook(rel) {
		return langShell
	}
	return langNone
}

func isGitHook(rel string) bool {
	return strings.Contains(rel, ".git/hooks/") || strings.HasPrefix(rel, ".git/hooks/")
}

const (
	maxPatternChunk = 8 << 10 // bound regex input per chunk
	patternOverlap  = 256     // overlap so payloads spanning a cut are still seen
)

// forLineChunks runs fn on overlapping slices of a long line so minified
// payloads past the first chunk are still matched without unbounded regex cost.
func forLineChunks(line string, fn func(chunk string)) {
	if len(line) <= maxPatternChunk {
		fn(line)
		return
	}
	step := maxPatternChunk - patternOverlap
	if step < 1 {
		step = maxPatternChunk
	}
	for start := 0; start < len(line); start += step {
		end := start + maxPatternChunk
		if end > len(line) {
			end = len(line)
		}
		fn(line[start:end])
		if end == len(line) {
			return
		}
	}
}

func near(a, b, window int) bool {
	if a == 0 || b == 0 {
		return false
	}
	d := a - b
	if d < 0 {
		d = -d
	}
	return d < window
}

func firstLine(n ...int) int {
	for _, v := range n {
		if v != 0 {
			return v
		}
	}
	return 1
}

// correlatePatterns is a single pass: each regex runs once per line (long lines
// are scanned in overlapping chunks). Complementary signals must fall within
// correlateWindow lines (whole file if it is short).
func correlatePatterns(rel string, lines []string, lang fileLang) []Hit {
	if lang == langJS && strings.HasSuffix(strings.ToLower(rel), ".d.ts") {
		// Type declarations cannot execute; path/URL mentions in JSDoc are noise.
		return nil
	}
	window := correlateWindow
	if len(lines) <= shortFileLines {
		window = len(lines)
		if window < 1 {
			window = 1
		}
	}
	var (
		phpSink, phpDecode, phpInput, phpExec, phpPregE int
		jsDyn, jsDecode, jsExec, jsShell, jsCred, jsNet int
		jsRead                                          int
		pyDyn, pyDecode, pyExec, pyDown                 int
		shPS                                            int
		hitPHPWeb, hitPHPExec                           int
		hitJSEval, hitJSExfil, hitJSShell               int
		hitPy                                           int
		hitShRev, hitShPipe                             int
		inBlockComment                                  bool
	)
	paired := func(a, b int) bool { return near(a, b, window) }

	for i, raw := range lines {
		n := i + 1
		line := raw
		if lang == langJS {
			line, inBlockComment = stripJSComments(raw, inBlockComment)
		}
		forLineChunks(line, func(chunk string) {
			switch lang {
			case langPHP:
				if rePHPSink.MatchString(chunk) {
					phpSink = n
				}
				if phpPregReplaceE(chunk) {
					phpPregE = n
					if phpSink == 0 {
						phpSink = n
					}
				}
				if rePHPDecode.MatchString(chunk) {
					phpDecode = n
				}
				if rePHPInput.MatchString(chunk) {
					phpInput = n
				}
				if rePHPExec.MatchString(chunk) {
					phpExec = n
				}
				if hitPHPWeb == 0 && (paired(phpSink, phpDecode) || paired(phpSink, phpInput) || paired(phpPregE, phpDecode) || paired(phpPregE, phpInput)) {
					hitPHPWeb = firstLine(phpSink, phpPregE)
				}
				if hitPHPExec == 0 && paired(phpExec, phpInput) {
					hitPHPExec = phpExec
				}
			case langJS:
				if reJSDyn.MatchString(chunk) {
					jsDyn = n
				}
				if reJSDecode.MatchString(chunk) || (reJSDecode2.MatchString(chunk) && strings.Contains(strings.ToLower(chunk), "base64")) {
					jsDecode = n
				}
				if reJSExec.MatchString(chunk) {
					jsExec = n
				}
				if reJSShell.MatchString(chunk) {
					jsShell = n
				}
				if reJSCred.MatchString(chunk) {
					jsCred = n
				}
				if reJSRead.MatchString(chunk) {
					jsRead = n
				}
				if reJSNet.MatchString(chunk) {
					jsNet = n
				}
				if hitJSEval == 0 && paired(jsDyn, jsDecode) {
					hitJSEval = jsDyn
				}
				if hitJSExfil == 0 && paired(jsCred, jsRead) && (paired(jsCred, jsNet) || paired(jsRead, jsNet)) {
					hitJSExfil = firstLine(jsCred, jsRead)
				}
				if hitJSShell == 0 && (paired(jsExec, jsShell) || paired(jsExec, jsDecode)) {
					hitJSShell = jsExec
				}
			case langPy:
				if rePyDyn.MatchString(chunk) {
					pyDyn = n
				}
				if rePyDecode.MatchString(chunk) {
					pyDecode = n
				}
				if rePyExec.MatchString(chunk) {
					pyExec = n
				}
				if rePyDown.MatchString(chunk) {
					pyDown = n
				}
				if hitPy == 0 && (paired(pyDyn, pyDecode) || paired(pyExec, pyDecode) || paired(pyExec, pyDown)) {
					hitPy = firstLine(pyDyn, pyExec)
				}
			case langShell, langCI:
				if reShReverse.MatchString(chunk) {
					if hitShRev == 0 {
						hitShRev = n
					}
				}
				if reShPipe.MatchString(chunk) || reShPSEnc.MatchString(chunk) {
					if hitShPipe == 0 {
						hitShPipe = n
					}
				}
				if reShPSEnc.MatchString(chunk) {
					shPS = n
				}
			}
		})
	}

	var hits []Hit
	switch lang {
	case langPHP:
		if hitPHPWeb != 0 {
			hits = append(hits, Hit{Kind: KindPHPWebshell, Severity: SeverityCritical, Line: hitPHPWeb, Message: Message(KindPHPWebshell)})
		}
		if hitPHPExec != 0 {
			hits = append(hits, Hit{Kind: KindPHPExec, Severity: SeverityCritical, Line: hitPHPExec, Message: Message(KindPHPExec)})
		}
	case langJS:
		if hitJSEval != 0 {
			hits = append(hits, Hit{Kind: KindJSEval, Severity: SeverityHigh, Line: hitJSEval, Message: Message(KindJSEval)})
		}
		if hitJSExfil != 0 {
			hits = append(hits, Hit{Kind: KindJSExfil, Severity: SeverityHigh, Line: hitJSExfil, Message: Message(KindJSExfil)})
		}
		if hitJSShell != 0 {
			hits = append(hits, Hit{Kind: KindJSShell, Severity: SeverityHigh, Line: hitJSShell, Message: Message(KindJSShell)})
		}
	case langPy:
		if hitPy != 0 {
			hits = append(hits, Hit{Kind: KindPyExec, Severity: SeverityHigh, Line: hitPy, Message: Message(KindPyExec)})
		}
	case langShell:
		if hitShRev != 0 {
			hits = append(hits, Hit{Kind: KindShellReverse, Severity: SeverityCritical, Line: hitShRev, Message: Message(KindShellReverse)})
		}
		if hitShPipe != 0 || shPS != 0 {
			line := hitShPipe
			if line == 0 {
				line = shPS
			}
			hits = append(hits, Hit{Kind: KindShellDownload, Severity: SeverityHigh, Line: line, Message: Message(KindShellDownload)})
		}
		if isGitHook(rel) && (hitShRev != 0 || hitShPipe != 0 || shPS != 0) {
			hits = append(hits, Hit{Kind: KindCIPersist, Severity: SeverityCritical, Line: firstLine(hitShRev, hitShPipe, shPS), Message: Message(KindCIPersist)})
		}
	case langCI:
		if hitShRev != 0 || hitShPipe != 0 || shPS != 0 {
			hits = append(hits, Hit{Kind: KindCIPersist, Severity: SeverityCritical, Line: firstLine(hitShRev, hitShPipe, shPS), Message: Message(KindCIPersist)})
		}
	}
	return hits
}

func uploadScriptHit(rel string) *Hit {
	lower := strings.ToLower(filepathToSlash(rel))
	ext := strings.ToLower(path.Ext(lower))
	switch ext {
	case ".php", ".phtml", ".phar", ".jsp", ".asp", ".aspx", ".cgi", ".sh":
	default:
		return nil
	}
	for _, d := range uploadDirs {
		if strings.Contains(lower, d) {
			return &Hit{
				Kind:     KindUploadScript,
				Severity: SeverityHigh,
				Line:     1,
				Message:  Message(KindUploadScript),
			}
		}
	}
	return nil
}

func filepathToSlash(p string) string {
	return strings.ReplaceAll(p, "\\", "/")
}

// stripJSComments removes // and /* */ comments while preserving string
// contents so deny-lists and JSDoc do not feed credential/shell rules.
// inBlock carries an open /* across lines.
func stripJSComments(line string, inBlock bool) (string, bool) {
	var b strings.Builder
	b.Grow(len(line))
	i := 0
	for i < len(line) {
		if inBlock {
			if i+1 < len(line) && line[i] == '*' && line[i+1] == '/' {
				inBlock = false
				i += 2
				continue
			}
			i++
			continue
		}
		c := line[i]
		if c == '"' || c == '\'' || c == '`' {
			q := c
			b.WriteByte(c)
			i++
			for i < len(line) {
				if line[i] == '\\' && i+1 < len(line) {
					b.WriteByte(line[i])
					b.WriteByte(line[i+1])
					i += 2
					continue
				}
				b.WriteByte(line[i])
				if line[i] == q {
					i++
					break
				}
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(line) {
			switch line[i+1] {
			case '/':
				return b.String(), inBlock
			case '*':
				inBlock = true
				i += 2
				continue
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), inBlock
}
