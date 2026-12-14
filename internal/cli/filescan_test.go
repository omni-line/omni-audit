package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/omni-line/omni-audit/internal/cli"
	"github.com/omni-line/omni-audit/internal/integrity"
)

func TestFilescanFindsWebshell(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "w.php"), `<?php eval(base64_decode($_POST['x'])); ?>`)
	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"filescan", root, "--format", "json", "--no-marketing"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("exit=%d err=%s out=%s", code, errBuf.String(), out.String())
	}
	var doc struct {
		Findings []struct {
			Reason string `json:"reason"`
			Kind   string `json:"kind"`
		} `json:"findings"`
		Checks []string `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("json: %v\n%s", err, out.String())
	}
	if len(doc.Findings) == 0 {
		t.Fatal("expected findings")
	}
	if doc.Findings[0].Reason != "filesystem" {
		t.Fatalf("reason=%s", doc.Findings[0].Reason)
	}
	if len(doc.Checks) != 1 || doc.Checks[0] != "filesystem" {
		t.Fatalf("checks=%v", doc.Checks)
	}
}

func TestFilescanClean(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "ok.js"), `export const x = 1;`)
	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"filescan", root, "-q", "--no-marketing"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit=%d err=%s out=%s", code, errBuf.String(), out.String())
	}
}

func TestFilescanMissingRoot(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"filescan", filepath.Join(t.TempDir(), "missing"), "--no-marketing"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit=%d want 2 err=%s", code, errBuf.String())
	}
}

func TestIntegrityInitAndCheck(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "a.txt"), "one")
	var out, errBuf bytes.Buffer
	code := cli.Run([]string{"integrity", "init", root, "--output", integrity.DefaultManifestName}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init exit=%d err=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	code = cli.Run([]string{"integrity", "check", root, "--format", "json", "--no-marketing"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("check clean exit=%d err=%s out=%s", code, errBuf.String(), out.String())
	}

	mustWrite(t, filepath.Join(root, "planted.txt"), "evil")
	out.Reset()
	errBuf.Reset()
	code = cli.Run([]string{"integrity", "check", root, "--format", "json", "--no-marketing"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("check drift exit=%d want 1 err=%s out=%s", code, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), `"kind": "added"`) && !strings.Contains(out.String(), `"kind":"added"`) {
		t.Fatalf("expected added finding: %s", out.String())
	}
}

func TestFilescanHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := cli.Run([]string{"filescan", "-h"}, &out, &errBuf); code != 0 {
		t.Fatalf("exit=%d", code)
	}
	if !strings.Contains(errBuf.String(), "filescan") {
		t.Fatalf("usage: %s", errBuf.String())
	}
}

func TestOnlyFilesystem(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "package.json"), `{"dependencies":{"left-pad":"1.0.0"}}`)
	mustWrite(t, filepath.Join(root, "evil.php"), `<?php eval(base64_decode($_GET['c'])); ?>`)
	var out, errBuf bytes.Buffer
	code := cli.Run([]string{root, "--only", "filesystem", "--format", "json", "--no-marketing", "--fail-on", "none"}, &out, &errBuf)
	if code != 0 && code != 1 {
		t.Fatalf("exit=%d err=%s", code, errBuf.String())
	}
	var doc struct {
		Checks   []string `json:"checks"`
		Findings []struct {
			Reason string `json:"reason"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Checks) != 1 || doc.Checks[0] != "filesystem" {
		t.Fatalf("checks=%v", doc.Checks)
	}
	for _, f := range doc.Findings {
		if f.Reason != "filesystem" {
			t.Fatalf("unexpected reason %s", f.Reason)
		}
	}
}

func TestIntegrityHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := cli.Run([]string{"integrity", "--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("exit=%d err=%s", code, errBuf.String())
	}
}

// ensure mustWrite exists in this package (defined in cli_test.go).
var _ = os.WriteFile
