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

	"github.com/omni-line/omni-audit/internal/discover"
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

// WriteManifest writes m in the stable text format.
func WriteManifest(w io.Writer, m Manifest) error {
	bw := bufio.NewWriter(w)
	fmt.Fprintf(bw, "# %s\n", ManifestVersion)
	if !m.Generated.IsZero() {
		fmt.Fprintf(bw, "# generated: %s\n", m.Generated.UTC().Format(time.RFC3339))
	}
	if m.RootHint != "" {
		fmt.Fprintf(bw, "# root: %s\n", m.RootHint)
	}
	fmt.Fprintln(bw, "# path<TAB>sha256<TAB>size")
	for _, e := range m.Entries {
		if _, err := fmt.Fprintf(bw, "%s\t%s\t%d\n", e.Path, e.Hash, e.Size); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// ReadManifest parses a baseline written by WriteManifest.
func ReadManifest(r io.Reader) (Manifest, error) {
	var m Manifest
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if strings.HasPrefix(trim, "#") {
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
				m.RootHint = strings.TrimSpace(strings.TrimPrefix(body, "root:"))
			}
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 3 {
			return Manifest{}, fmt.Errorf("integrity: bad manifest line %q", line)
		}
		var size int64
		if _, err := fmt.Sscanf(parts[2], "%d", &size); err != nil {
			return Manifest{}, fmt.Errorf("integrity: bad size on %q: %w", parts[0], err)
		}
		hash := strings.ToLower(parts[1])
		if len(hash) != 64 {
			return Manifest{}, fmt.Errorf("integrity: bad hash for %q", parts[0])
		}
		m.Entries = append(m.Entries, Entry{Path: parts[0], Hash: hash, Size: size})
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
	for path, e := range got {
		prev, ok := want[path]
		if !ok {
			diffs = append(diffs, Diff{Kind: KindAdded, Path: path, Actual: e.Hash, Size: e.Size})
			continue
		}
		if prev.Hash != e.Hash {
			diffs = append(diffs, Diff{Kind: KindModified, Path: path, Expected: prev.Hash, Actual: e.Hash, Size: e.Size})
		}
	}
	for path, e := range want {
		if _, ok := got[path]; !ok {
			diffs = append(diffs, Diff{Kind: KindDeleted, Path: path, Expected: e.Hash, Size: e.Size})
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
	var entries []Entry
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if p == root {
				return walkErr
			}
			return nil // skip unreadable leaves
		}
		rel := relSlash(root, p)
		if p != root && d.IsDir() {
			name := d.Name()
			if !opts.IncludeGit && name == ".git" {
				return filepath.SkipDir
			}
			if _, skip := discover.SkipDirs[name]; skip && name != ".git" {
				return filepath.SkipDir
			}
			if opts.Exclude != nil && (opts.Exclude.Match(rel) || opts.Exclude.Match(name)) {
				return filepath.SkipDir
			}
			// Never include the baseline file's parent specials beyond excludes.
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if opts.Exclude != nil && (opts.Exclude.Match(rel) || opts.Exclude.Match(d.Name())) {
			return nil
		}
		// Skip the baseline file itself when named the default.
		if path.Base(rel) == DefaultManifestName || strings.HasSuffix(rel, "/"+DefaultManifestName) {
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
