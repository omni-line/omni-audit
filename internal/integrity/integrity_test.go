package integrity_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/omni-line/omni-audit/internal/integrity"
	"github.com/omni-line/omni-audit/internal/match"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInitCheckClean(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a.txt"), "hello")
	write(t, filepath.Join(root, "sub", "b.txt"), "world")

	man, err := integrity.Init(root, integrity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(man.Entries) != 2 {
		t.Fatalf("entries=%d want 2", len(man.Entries))
	}
	var buf bytes.Buffer
	if err := integrity.WriteManifest(&buf, man); err != nil {
		t.Fatal(err)
	}
	parsed, err := integrity.ReadManifest(&buf)
	if err != nil {
		t.Fatal(err)
	}
	diffs, err := integrity.Check(root, parsed, integrity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(diffs) != 0 {
		t.Fatalf("clean check diffs=%+v", diffs)
	}
}

func TestCheckAddedModifiedDeleted(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "keep.txt"), "same")
	write(t, filepath.Join(root, "change.txt"), "v1")
	write(t, filepath.Join(root, "gone.txt"), "bye")

	man, err := integrity.Init(root, integrity.Options{})
	if err != nil {
		t.Fatal(err)
	}

	write(t, filepath.Join(root, "change.txt"), "v2")
	write(t, filepath.Join(root, "new.txt"), "planted")
	if err := os.Remove(filepath.Join(root, "gone.txt")); err != nil {
		t.Fatal(err)
	}

	diffs, err := integrity.Check(root, man, integrity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	byKind := map[string][]string{}
	for _, d := range diffs {
		byKind[d.Kind] = append(byKind[d.Kind], d.Path)
	}
	if len(byKind[integrity.KindAdded]) != 1 || byKind[integrity.KindAdded][0] != "new.txt" {
		t.Fatalf("added=%v", byKind[integrity.KindAdded])
	}
	if len(byKind[integrity.KindModified]) != 1 || byKind[integrity.KindModified][0] != "change.txt" {
		t.Fatalf("modified=%v", byKind[integrity.KindModified])
	}
	if len(byKind[integrity.KindDeleted]) != 1 || byKind[integrity.KindDeleted][0] != "gone.txt" {
		t.Fatalf("deleted=%v", byKind[integrity.KindDeleted])
	}
}

func TestExclude(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "tracked.txt"), "a")
	write(t, filepath.Join(root, "tmp", "noise.txt"), "b")
	ex, err := match.Compile("tmp")
	if err != nil {
		t.Fatal(err)
	}
	man, err := integrity.Init(root, integrity.Options{Exclude: ex})
	if err != nil {
		t.Fatal(err)
	}
	if len(man.Entries) != 1 || man.Entries[0].Path != "tracked.txt" {
		t.Fatalf("entries=%+v", man.Entries)
	}
	write(t, filepath.Join(root, "tmp", "more.txt"), "c")
	diffs, err := integrity.Check(root, man, integrity.Options{Exclude: ex})
	if err != nil {
		t.Fatal(err)
	}
	if len(diffs) != 0 {
		t.Fatalf("excluded noise should not drift: %+v", diffs)
	}
}

func TestDeterministicOrder(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "z.txt"), "z")
	write(t, filepath.Join(root, "a.txt"), "a")
	write(t, filepath.Join(root, "m.txt"), "m")
	man, err := integrity.Init(root, integrity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if man.Entries[0].Path != "a.txt" || man.Entries[2].Path != "z.txt" {
		t.Fatalf("unsorted: %+v", man.Entries)
	}
}

func TestSkipsGitButHashesNodeModules(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "app.go"), "package main")
	write(t, filepath.Join(root, ".git", "objects", "x"), "obj")
	write(t, filepath.Join(root, "node_modules", "pkg", "index.js"), "1")
	man, err := integrity.Init(root, integrity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]bool{}
	for _, e := range man.Entries {
		paths[e.Path] = true
	}
	if !paths["app.go"] || !paths["node_modules/pkg/index.js"] {
		t.Fatalf("entries=%+v", man.Entries)
	}
	if paths[".git/objects/x"] {
		t.Fatal(".git should be skipped")
	}
}

func TestSkipRelExactPath(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a.txt"), "a")
	write(t, filepath.Join(root, "baseline.txt"), "manifest")
	write(t, filepath.Join(root, "uploads", ".omni-audit-integrity"), "planted")
	man, err := integrity.Init(root, integrity.Options{SkipRel: "baseline.txt"})
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]bool{}
	for _, e := range man.Entries {
		paths[e.Path] = true
	}
	if paths["baseline.txt"] {
		t.Fatal("SkipRel baseline.txt should be omitted")
	}
	if !paths["uploads/.omni-audit-integrity"] {
		t.Fatal("other .omni-audit-integrity paths must still be hashed")
	}
}

func TestPathEscapingRoundTrip(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "#notes.txt"), "secret")
	man, err := integrity.Init(root, integrity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := integrity.WriteManifest(&buf, man); err != nil {
		t.Fatal(err)
	}
	parsed, err := integrity.ReadManifest(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Entries) != 1 || parsed.Entries[0].Path != "#notes.txt" {
		t.Fatalf("parsed=%+v", parsed.Entries)
	}
	diffs, err := integrity.Check(root, parsed, integrity.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(diffs) != 0 {
		t.Fatalf("round-trip diffs=%+v", diffs)
	}
}
