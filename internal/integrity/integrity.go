// Package integrity builds and verifies deterministic SHA-256 baselines of
// a directory tree. It is offline and does not require a .git directory.
package integrity

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/omni-line/omni-audit/internal/filescan"
	"github.com/omni-line/omni-audit/internal/match"
)

const (
	// ManifestVersion identifies the on-disk format.
	ManifestVersion = "omni-audit-integrity-v1"
	// DefaultManifestName is the default baseline filename.
	DefaultManifestName = ".omni-audit-integrity"
)

// Entry is one hashed file in a baseline.
type Entry struct {
	Path string // slash-separated relative path
	Hash string // lowercase hex SHA-256
	Size int64
}

// Manifest is a sorted baseline.
type Manifest struct {
	Version   string
	Generated time.Time
	RootHint  string
	Entries   []Entry
}

// Diff kinds.
const (
	KindAdded    = "added"
	KindModified = "modified"
	KindDeleted  = "deleted"
)

// Diff is one baseline drift finding.
type Diff struct {
	Kind     string
	Path     string
	Expected string // hash when modified/deleted
	Actual   string // hash when added/modified
	Size     int64
}

// Options configures Init and Check.
type Options struct {
	Exclude *match.Matcher
	// IncludeGit when true also hashes under .git (default false; .git is skipped).
	IncludeGit bool
	// SkipRel is the slash-separated relative path of the manifest file itself
	// when it lives under the scanned root. Only that exact path is omitted.
	SkipRel string
}

// Init walks root and returns a deterministic Manifest.
func Init(root string, opts Options) (Manifest, error) {
	entries, err := hashTree(root, opts)
	if err != nil {
		return Manifest{}, err
	}
	return Manifest{
		Version:   ManifestVersion,
		Generated: time.Now().UTC().Truncate(time.Second),
		RootHint:  filepath.Base(filepath.Clean(root)),
		Entries:   entries,
	}, nil
}

// WriteManifest writes m in the stable text format. Paths are escaped so a
// leading '#' or embedded tab/newline cannot break parsing.
func WriteManifest(w io.Writer, m Manifest) error {
	bw := bufio.NewWriter(w)
	fmt.Fprintf(bw, "# %s\n", ManifestVersion)
	if !m.Generated.IsZero() {
		fmt.Fprintf(bw, "# generated: %s\n", m.Generated.UTC().Format(time.RFC3339))
	}
	if m.RootHint != "" {
		fmt.Fprintf(bw, "# root: %s\n", escapeField(m.RootHint))
	}
	fmt.Fprintln(bw, "# path<TAB>sha256<TAB>size")
	for _, e := range m.Entries {
		if _, err := fmt.Fprintf(bw, "%s\t%s\t%d\n", escapeField(e.Path), e.Hash, e.Size); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// ReadManifest parses a baseline written by WriteManifest. '#' comments are
// only recognized in the header block (before the first data line).
func ReadManifest(r io.Reader) (Manifest, error) {
	var m Manifest
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	inHeader := true
	for sc.Scan() {
		line := sc.Text()
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if inHeader && strings.HasPrefix(trim, "#") {
			body := strings.TrimSpace(strings.TrimPrefix(trim, "#"))
			switch {
			case strings.HasPrefix(body, ManifestVersion) || body == ManifestVersion:
				m.Version = ManifestVersion
			case strings.HasPrefix(body, "generated:"):
				t, err := time.Parse(time.RFC3339, strings.TrimSpace(strings.TrimPrefix(body, "generated:")))
				if err == nil {
					m.Generated = t
				}
			case strings.HasPrefix(body, "root:"):
				root, err := unescapeField(strings.TrimSpace(strings.TrimPrefix(body, "root:")))
				if err != nil {
					return Manifest{}, fmt.Errorf("integrity: bad root field: %w", err)
				}
				m.RootHint = root
			}
			continue
		}
		inHeader = false
		parts := strings.Split(line, "\t")
		if len(parts) != 3 {
			return Manifest{}, fmt.Errorf("integrity: bad manifest line %q", line)
		}
		p, err := unescapeField(parts[0])
		if err != nil {
			return Manifest{}, fmt.Errorf("integrity: bad path %q: %w", parts[0], err)
		}
		var size int64
		if _, err := fmt.Sscanf(parts[2], "%d", &size); err != nil {
			return Manifest{}, fmt.Errorf("integrity: bad size on %q: %w", p, err)
		}
		hash := strings.ToLower(parts[1])
		if len(hash) != 64 {
			return Manifest{}, fmt.Errorf("integrity: bad hash for %q", p)
		}
		m.Entries = append(m.Entries, Entry{Path: p, Hash: hash, Size: size})
	}
	if err := sc.Err(); err != nil {
		return Manifest{}, err
	}
	if m.Version == "" {
		m.Version = ManifestVersion
	}
	return m, nil
}

// Check compares the current tree under root to baseline and returns diffs.
func Check(root string, baseline Manifest, opts Options) ([]Diff, error) {
	current, err := hashTree(root, opts)
	if err != nil {
		return nil, err
	}
	want := map[string]Entry{}
	for _, e := range baseline.Entries {
		want[e.Path] = e
	}
	got := map[string]Entry{}
	for _, e := range current {
		got[e.Path] = e
	}
	var diffs []Diff
	for p, e := range got {
		prev, ok := want[p]
		if !ok {
			diffs = append(diffs, Diff{Kind: KindAdded, Path: p, Actual: e.Hash, Size: e.Size})
			continue
		}
		if prev.Hash != e.Hash {
			diffs = append(diffs, Diff{Kind: KindModified, Path: p, Expected: prev.Hash, Actual: e.Hash, Size: e.Size})
		}
	}
	for p, e := range want {
		if _, ok := got[p]; !ok {
			diffs = append(diffs, Diff{Kind: KindDeleted, Path: p, Expected: e.Hash, Size: e.Size})
		}
	}
	sort.Slice(diffs, func(i, j int) bool {
		if diffs[i].Path != diffs[j].Path {
			return diffs[i].Path < diffs[j].Path
		}
		return diffs[i].Kind < diffs[j].Kind
	})
	return diffs, nil
}

func hashTree(root string, opts Options) ([]Entry, error) {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	skipRel := path.Clean("/" + strings.TrimPrefix(opts.SkipRel, "./"))
	skipRel = strings.TrimPrefix(skipRel, "/")
	var entries []Entry
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if p == root {
				return walkErr
			}
			return nil
		}
		rel := relSlash(root, p)
		if p != root && d.IsDir() {
			name := d.Name()
			if !opts.IncludeGit && name == ".git" {
				return filepath.SkipDir
			}
			if _, skip := filescan.SkipDirs[name]; skip {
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
		if skipRel != "" && rel == skipRel {
			return nil
		}
		info, err := os.Lstat(p)
		if err != nil {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if !insideRoot(realRoot, p) {
				return nil
			}
			info, err = os.Stat(p)
			if err != nil || !info.Mode().IsRegular() {
				return nil
			}
		} else if !info.Mode().IsRegular() {
			return nil
		}
		sum, size, err := hashFile(p)
		if err != nil {
			return nil
		}
		entries = append(entries, Entry{Path: rel, Hash: sum, Size: size})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !fi.Mode().IsRegular() {
		return "", 0, errors.New("not a regular file")
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func escapeField(s string) string {
	if !strings.HasPrefix(s, "#") && !strings.ContainsAny(s, "\\\t\n\r") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			b.WriteString(`\\`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '#':
			if i == 0 {
				b.WriteString(`\#`)
			} else {
				b.WriteByte('#')
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func unescapeField(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i >= len(s) {
			return "", errors.New("trailing backslash")
		}
		switch s[i] {
		case '\\':
			b.WriteByte('\\')
		case 't':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case '#':
			b.WriteByte('#')
		default:
			return "", fmt.Errorf("unknown escape \\%c", s[i])
		}
	}
	out := b.String()
	if !utf8.ValidString(out) {
		return "", errors.New("invalid UTF-8 after unescape")
	}
	return out, nil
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
