// Package filescan detects malware, injection payloads, and file anomalies
// on the local filesystem. It is offline: no network, no execution.
//
// Four layers run on each candidate file:
//  1. Known SHA-256 IOCs and declarative signature rules
//  2. Context-aware pattern detection (obfuscation/input + dangerous sink)
//  3. Magic-byte vs extension mismatch, Trojan Source Unicode, entropy+sink
//
// Directory integrity (baseline init/check) lives in internal/integrity.
package filescan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/omni-line/omni-audit/internal/match"
)

// SkipDirs are dependency caches and VCS metadata the filesystem walk does
// not enter. Unlike discover.SkipDirs, vendor/dist/build/target/node_modules
// are scanned so planted payloads there are still visible; those dirs are
// only skipped for entropy scoring.
var SkipDirs = map[string]struct{}{
	"bower_components": {},
	"jspm_packages":    {},
	".bundle":          {},
	".svn":             {},
	".hg":              {},
	"__pycache__":      {},
	"site-packages":    {},
	".eggs":            {},
	".tox":             {},
	".nox":             {},
	".mypy_cache":      {},
	".pytest_cache":    {},
	".ruff_cache":      {},
	".venv":            {},
	"venv":             {},
}

// ErrTruncated marks a file whose content was only partly scanned.
var ErrTruncated = errors.New("file exceeds content scan cap; hashed fully for IOCs, content checked on prefix only")

// Finding kinds (stable JSON `kind` values).
const (
	KindHashIOC       = "hash_ioc"
	KindSignature     = "signature"
	KindPHPWebshell   = "php_webshell" //nolint:gosec // finding kind constant, not a credential
	KindPHPExec       = "php_exec"
	KindJSEval        = "js_eval_payload"
	KindJSExfil       = "js_credential_exfil"
	KindJSShell       = "js_shell_exec"
	KindPyExec        = "python_exec"
	KindShellReverse  = "shell_reverse"
	KindShellDownload = "shell_download_exec"
	KindCIPersist     = "ci_persistence"
	KindUploadScript  = "upload_script"
	KindMagicMismatch = "magic_mismatch"
	KindTrojanSource  = "trojan_source"
	KindHighEntropy   = "high_entropy"
)

// MaxScanSize caps how much of a file is read for content analysis.
const MaxScanSize = 2 << 20 // 2 MiB

// Hit is one filesystem finding before it is mapped into scan.Finding.
type Hit struct {
	Kind     string
	Severity string
	Line     int
	Message  string
	RuleID   string // optional signature / IOC identifier
}

// Options configures Scan.
type Options struct {
	Exclude      *match.Matcher
	CustomHashes map[string]struct{} // lowercase hex SHA-256
	// SkipEntropyDirs skips Shannon/long-line scoring under these basenames
	// (in addition to discover.SkipDirs and known bundle suffixes).
	SkipEntropyDirs map[string]struct{}
}

// Problem is a path that could not be scanned.
type Problem struct {
	Path string
	Err  error
}

// Result is the outcome of Scan.
type Result struct {
	Hits     []FileHit
	Problems []Problem
	Files    int // files whose content was examined
}

// FileHit ties hits to a path (slash-separated relative when under root).
type FileHit struct {
	Path string // absolute or walk path
	Rel  string // slash-separated relative to root
	Hits []Hit
}

// ErrOutsideRoot marks a symlink that resolves outside the scan root.
var ErrOutsideRoot = errors.New("symlink resolves outside the scan root; skipped")

// Scan walks root and applies every detection layer. Symlinked directories are
// not followed; symlinked files are read only when they resolve inside root.
func Scan(root string, opts Options) (Result, error) {
	var res Result
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return res, err
	}
	hashes := DefaultHashes()
	for h := range opts.CustomHashes {
		hashes[strings.ToLower(h)] = struct{}{}
	}
	rules := DefaultRules()

	err = walk(root, realRoot, opts, func(p, rel string, data []byte, sum string) {
		res.Files++
		var hits []Hit
		if _, ok := hashes[sum]; ok {
			hits = append(hits, Hit{
				Kind:     KindHashIOC,
				Severity: SeverityCritical,
				Line:     1,
				Message:  Message(KindHashIOC),
				RuleID:   "sha256:" + sum[:16],
			})
		}
		hits = append(hits, matchSignatures(rel, data, rules)...)
		hits = append(hits, matchPatterns(rel, data)...)
		hits = append(hits, matchAnomalies(rel, data, opts)...)
		if len(hits) == 0 {
			return
		}
		hits = dedupeHits(hits)
		res.Hits = append(res.Hits, FileHit{Path: p, Rel: rel, Hits: hits})
	}, &res)
	return res, err
}

type visitFn func(path, rel string, data []byte, sha256hex string)

func walk(root, realRoot string, opts Options, visit visitFn, res *Result) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if p == root {
				return walkErr
			}
			res.Problems = append(res.Problems, Problem{Path: p, Err: walkErr})
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		rel := relSlash(root, p)
		if p != root && d.IsDir() {
			name := d.Name()
			if skipDir(name, rel, opts) {
				return filepath.SkipDir
			}
			// Descend into .git only for hooks/.
			if name == ".git" {
				hooks := filepath.Join(p, "hooks")
				if info, err := os.Stat(hooks); err == nil && info.IsDir() {
					_ = filepath.WalkDir(hooks, func(hp string, hd fs.DirEntry, herr error) error {
						if herr != nil {
							res.Problems = append(res.Problems, Problem{Path: hp, Err: herr})
							return nil
						}
						if hd.IsDir() {
							return nil
						}
						return considerFile(root, realRoot, hp, visit, res)
					})
				}
				return filepath.SkipDir
			}
			if opts.Exclude != nil && (opts.Exclude.Match(rel) || opts.Exclude.Match(name)) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if opts.Exclude != nil && (opts.Exclude.Match(rel) || opts.Exclude.Match(d.Name())) {
			return nil
		}
		return considerFile(root, realRoot, p, visit, res)
	})
}

func considerFile(root, realRoot, p string, visit visitFn, res *Result) error {
	info, err := os.Lstat(p)
	if err != nil {
		res.Problems = append(res.Problems, Problem{Path: p, Err: err})
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if !insideRoot(realRoot, p) {
			res.Problems = append(res.Problems, Problem{Path: p, Err: ErrOutsideRoot})
			return nil
		}
		info, err = os.Stat(p)
		if err != nil {
			res.Problems = append(res.Problems, Problem{Path: p, Err: err})
			return nil
		}
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	sum, data, truncated, err := readAndHash(p, info.Size())
	if err != nil {
		res.Problems = append(res.Problems, Problem{Path: p, Err: err})
		return nil
	}
	if truncated {
		res.Problems = append(res.Problems, Problem{Path: p, Err: ErrTruncated})
	}
	visit(p, relSlash(root, p), data, sum)
	return nil
}

// readAndHash stream-hashes the whole file for IOC matching and returns up to
// MaxScanSize bytes for content analysis. truncated is true when the file is
// larger than the content cap.
func readAndHash(p string, size int64) (sumHex string, data []byte, truncated bool, err error) {
	f, err := os.Open(p)
	if err != nil {
		return "", nil, false, err
	}
	defer f.Close()
	h := sha256.New()
	data, err = io.ReadAll(io.LimitReader(f, MaxScanSize))
	if err != nil {
		return "", nil, false, err
	}
	if _, err := h.Write(data); err != nil {
		return "", nil, false, err
	}
	rest, err := io.Copy(h, f)
	if err != nil {
		return "", nil, false, err
	}
	truncated = size > MaxScanSize || rest > 0
	return hex.EncodeToString(h.Sum(nil)), data, truncated, nil
}

// ErrFileTooLarge describes the content scan cap for messages.
var ErrFileTooLarge = fmt.Errorf("file exceeds %d MiB content scan cap", MaxScanSize>>20)

func skipDir(name, rel string, opts Options) bool {
	if name == ".git" {
		return false // special-cased in walk
	}
	if _, ok := SkipDirs[name]; ok {
		return true
	}
	if opts.Exclude != nil && (opts.Exclude.Match(rel) || opts.Exclude.Match(name)) {
		return true
	}
	return false
}

func relSlash(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == "." {
		return path.Base(filepath.ToSlash(p))
	}
	return filepath.ToSlash(rel)
}

func insideRoot(realRoot, p string) bool {
	target, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(realRoot, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func dedupeHits(hits []Hit) []Hit {
	seen := map[string]bool{}
	var out []Hit
	for _, h := range hits {
		key := h.Kind + "\x00" + h.RuleID
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h)
	}
	return out
}
