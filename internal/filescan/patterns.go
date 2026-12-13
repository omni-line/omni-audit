package filescan

import (
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Correlation windows match installhook: short files are whole-file;
// longer files use a sliding window so unrelated tokens do not combine.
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
	reJSNet     = regexp.MustCompile(`(?i)(?:https?://|\bfetch\s*\(|\bhttps?\.request\s*\(|\bhttp\.get\s*\(|\bnet\.connect\s*\(|\baxios\b|\bXMLHttpRequest\b)`)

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
			b.WriteByte(s[i+1])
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

func patternHasEModifier(pat string) bool {
	if len(pat) < 2 {
		return false
	}
	delim := pat[0]
	// Find the last unescaped delimiter; modifiers follow.
	end := -1
	for i := 1; i < len(pat); i++ {
		if pat[i] != delim {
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

func correlatePatterns(rel string, lines []string, lang fileLang) []Hit {
	if len(lines) <= shortFileLines {
		return correlateWindowed(rel, lines, 0, lang)
	}
	seen := map[string]bool{}
	var hits []Hit
	for start := 0; start < len(lines); start++ {
		end := start + correlateWindow
		if end > len(lines) {
			end = len(lines)
		}
		for _, h := range correlateWindowed(rel, lines[start:end], start, lang) {
			if seen[h.Kind] {
				continue
			}
			seen[h.Kind] = true
			hits = append(hits, h)
		}
	}
	return hits
}

func correlateWindowed(rel string, lines []string, lineOffset int, lang fileLang) []Hit {
	var (
		phpSink, phpDecode, phpInput, phpExec, phpPregE bool
		phpSinkLine, phpExecLine                        int
		jsDyn, jsDecode, jsExec, jsShell, jsCred, jsNet bool
		jsDynLine, jsExecLine, jsCredLine               int
		pyDyn, pyDecode, pyExec, pyDown                 bool
		pyDynLine, pyExecLine                           int
		shReverse, shPipe, shPS                         bool
		shLine                                          int
	)
	for i, line := range lines {
		n := lineOffset + i + 1
		switch lang {
		case langPHP:
			if rePHPSink.MatchString(line) {
				phpSink = true
				if phpSinkLine == 0 {
					phpSinkLine = n
				}
			}
			if phpPregReplaceE(line) {
				phpPregE = true
				phpSink = true
				if phpSinkLine == 0 {
					phpSinkLine = n
				}
			}
			if rePHPDecode.MatchString(line) {
				phpDecode = true
			}
			if rePHPInput.MatchString(line) {
				phpInput = true
			}
			if rePHPExec.MatchString(line) {
				phpExec = true
				if phpExecLine == 0 {
					phpExecLine = n
				}
			}
		case langJS:
			if reJSDyn.MatchString(line) {
				jsDyn = true
				if jsDynLine == 0 {
					jsDynLine = n
				}
			}
			if reJSDecode.MatchString(line) || (reJSDecode2.MatchString(line) && strings.Contains(strings.ToLower(line), "base64")) {
				jsDecode = true
			}
			if reJSExec.MatchString(line) {
				jsExec = true
				if jsExecLine == 0 {
					jsExecLine = n
				}
			}
			if reJSShell.MatchString(line) {
				jsShell = true
			}
			if reJSCred.MatchString(line) {
				jsCred = true
				if jsCredLine == 0 {
					jsCredLine = n
				}
			}
			if reJSNet.MatchString(line) {
				jsNet = true
			}
		case langPy:
			if rePyDyn.MatchString(line) {
				pyDyn = true
				if pyDynLine == 0 {
					pyDynLine = n
				}
			}
			if rePyDecode.MatchString(line) {
				pyDecode = true
			}
			if rePyExec.MatchString(line) {
				pyExec = true
				if pyExecLine == 0 {
					pyExecLine = n
				}
			}
			if rePyDown.MatchString(line) {
				pyDown = true
			}
		case langShell, langCI:
			if reShReverse.MatchString(line) {
				shReverse = true
				if shLine == 0 {
					shLine = n
				}
			}
			if reShPipe.MatchString(line) || reShPSEnc.MatchString(line) {
				shPipe = true
				if shLine == 0 {
					shLine = n
				}
			}
			if reShPSEnc.MatchString(line) {
				shPS = true
			}
		}
	}

	var hits []Hit
	switch lang {
	case langPHP:
		if (phpSink || phpPregE) && (phpDecode || phpInput) {
			hits = append(hits, Hit{Kind: KindPHPWebshell, Severity: SeverityCritical, Line: phpSinkLine, Message: Message(KindPHPWebshell)})
		}
		if phpExec && phpInput {
			hits = append(hits, Hit{Kind: KindPHPExec, Severity: SeverityCritical, Line: phpExecLine, Message: Message(KindPHPExec)})
		}
	case langJS:
		if jsDyn && jsDecode {
			hits = append(hits, Hit{Kind: KindJSEval, Severity: SeverityHigh, Line: jsDynLine, Message: Message(KindJSEval)})
		}
		if jsCred && jsNet {
			hits = append(hits, Hit{Kind: KindJSExfil, Severity: SeverityHigh, Line: jsCredLine, Message: Message(KindJSExfil)})
		}
		if jsExec && (jsShell || jsDecode) {
			hits = append(hits, Hit{Kind: KindJSShell, Severity: SeverityHigh, Line: jsExecLine, Message: Message(KindJSShell)})
		}
	case langPy:
		if pyDyn && pyDecode {
			hits = append(hits, Hit{Kind: KindPyExec, Severity: SeverityHigh, Line: pyDynLine, Message: Message(KindPyExec)})
		}
		if pyExec && (pyDecode || pyDown) {
			hits = append(hits, Hit{Kind: KindPyExec, Severity: SeverityHigh, Line: pyExecLine, Message: Message(KindPyExec)})
		}
	case langShell:
		if shReverse {
			hits = append(hits, Hit{Kind: KindShellReverse, Severity: SeverityCritical, Line: shLine, Message: Message(KindShellReverse)})
		}
		if shPipe || shPS {
			hits = append(hits, Hit{Kind: KindShellDownload, Severity: SeverityHigh, Line: shLine, Message: Message(KindShellDownload)})
		}
		if isGitHook(rel) && (shReverse || shPipe || shPS) {
			hits = append(hits, Hit{Kind: KindCIPersist, Severity: SeverityCritical, Line: shLine, Message: Message(KindCIPersist)})
		}
	case langCI:
		if shReverse || shPipe || shPS {
			hits = append(hits, Hit{Kind: KindCIPersist, Severity: SeverityCritical, Line: shLine, Message: Message(KindCIPersist)})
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
