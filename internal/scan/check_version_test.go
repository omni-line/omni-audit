package scan_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/omni-line/mal-check/pkg/maldb"
	"github.com/omni-line/omni-audit/internal/ecosystem"
	"github.com/omni-line/omni-audit/internal/registry"
	"github.com/omni-line/omni-audit/internal/scan"
)

func checkNames(t *testing.T, eco func(registry.Checker) ecosystem.Ecosystem, db *maldb.DB, names ...string) (*scan.Result, *countingChecker) {
	t.Helper()
	c := &countingChecker{status: registry.Exists}
	res, err := scan.Check(context.Background(), eco(c), names, scan.Options{NoTyposquat: true, Malicious: db})
	if err != nil {
		t.Fatal(err)
	}
	return res, c
}

// A name alone cannot say which version gets installed: a partly malicious
// package is reported with the versions to avoid, and the message names them
// instead of quoting an empty version.
func TestCheckPartlyMaliciousNameListsAffectedVersions(t *testing.T) {
	res, _ := checkNames(t, ecosystem.NPM, testMalDB(t), "hijacked")
	if len(res.Findings) != 1 {
		t.Fatalf("findings: %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.Reason != scan.ReasonMalicious || f.Severity != scan.SeverityHigh {
		t.Fatalf("finding: %+v", f)
	}
	if !reflect.DeepEqual(f.AffectedVersions, []string{"2.0.1"}) {
		t.Fatalf("affected_versions = %v", f.AffectedVersions)
	}
	if !strings.Contains(f.Message, "MAL-2: 2.0.1") || strings.Contains(f.Message, `""`) {
		t.Fatalf("message = %q", f.Message)
	}
}

func TestCheckPinnedVersion(t *testing.T) {
	db := testMalDB(t)

	res, c := checkNames(t, ecosystem.NPM, db, "hijacked@2.0.2")
	if len(res.Findings) != 0 || scan.Decide(res, "") != scan.DecisionAllow {
		t.Fatalf("clean version: %+v", res.Findings)
	}
	if c.calls["hijacked"] != 1 {
		t.Fatalf("registry lookup should use the bare name: %v", c.calls)
	}

	res, _ = checkNames(t, ecosystem.NPM, db, "hijacked@2.0.1")
	if len(res.Findings) != 1 || res.Findings[0].Severity != scan.SeverityCritical || res.Findings[0].Version != "2.0.1" {
		t.Fatalf("malicious version: %+v", res.Findings)
	}
	if !strings.Contains(res.Findings[0].Message, "at version 2.0.1") {
		t.Fatalf("message = %q", res.Findings[0].Message)
	}

	res, _ = checkNames(t, ecosystem.PyPI, db, "bad-pkg==1.0.0")
	if len(res.Findings) != 1 || res.Findings[0].Severity != scan.SeverityCritical {
		t.Fatalf("pypi pin: %+v", res.Findings)
	}

	// Two versions of one name: one registry lookup, each version judged.
	res, c = checkNames(t, ecosystem.NPM, db, "hijacked@2.0.1", "hijacked@2.0.2")
	if len(res.Findings) != 1 || res.Findings[0].Version != "2.0.1" || c.calls["hijacked"] != 1 {
		t.Fatalf("findings %+v calls %v", res.Findings, c.calls)
	}

	// A wholly malicious package stays critical with any version.
	res, _ = checkNames(t, ecosystem.NPM, db, "evil@1.0.0")
	if len(res.Findings) != 1 || res.Findings[0].Severity != scan.SeverityCritical {
		t.Fatalf("evil: %+v", res.Findings)
	}
}

// With no database passed, check reads the embedded snapshot. These two
// advisories arrived with the OpenSSF snapshot of 2026-12-15 (mal-check
// v0.2.2).
func TestCheckDefaultSnapshotPinnedVersions(t *testing.T) {
	for _, tc := range []struct{ arg, pkg, version, id string }{
		{"anthropic-utils==0.28.1", "anthropic-utils", "0.28.1", "MAL-2026-21797"},
		{"claude-utils==1.0.3", "claude-utils", "1.0.3", "MAL-2026-21798"},
	} {
		res, _ := checkNames(t, ecosystem.PyPI, nil, tc.arg)
		if len(res.Findings) != 1 {
			t.Fatalf("%s: findings = %+v", tc.arg, res.Findings)
		}
		f := res.Findings[0]
		if f.Reason != scan.ReasonMalicious || f.Severity != scan.SeverityCritical ||
			f.Package != tc.pkg || f.Version != tc.version || !reflect.DeepEqual(f.IDs, []string{tc.id}) {
			t.Fatalf("%s: finding = %+v", tc.arg, f)
		}
		if got := scan.Decide(res, ""); got != scan.DecisionBlock {
			t.Fatalf("%s: decision = %s", tc.arg, got)
		}
	}
}

func TestCheckRejectsVersionRanges(t *testing.T) {
	for _, arg := range []string{"hijacked@^2.0.0", "hijacked@", "hijacked@>=2", "@scope/x@~1.2"} {
		_, err := scan.Check(context.Background(), ecosystem.NPM(&countingChecker{status: registry.Exists}), []string{arg},
			scan.Options{NoTyposquat: true, Malicious: testMalDB(t)})
		if err == nil {
			t.Errorf("%s: want an error", arg)
		}
	}
}

func TestCheckAffectedVersionsFromRanges(t *testing.T) {
	db := malDBOf(t, maldb.Record{ID: "MAL-9", Ecosystem: maldb.NPM, Name: "ranged", Ranges: []maldb.Range{
		{Type: "SEMVER", Introduced: "1.2.0", Fixed: "1.2.4"},
		{Type: "SEMVER", Introduced: "0", LastAffected: "0.9.1"},
	}})
	res, _ := checkNames(t, ecosystem.NPM, db, "ranged")
	if len(res.Findings) != 1 {
		t.Fatalf("findings: %+v", res.Findings)
	}
	want := []string{">=1.2.0 <1.2.4", "<=0.9.1"}
	if got := res.Findings[0].AffectedVersions; !reflect.DeepEqual(got, want) {
		t.Fatalf("affected_versions = %v, want %v", got, want)
	}
	res, _ = checkNames(t, ecosystem.NPM, db, "ranged@1.2.4")
	if len(res.Findings) != 0 {
		t.Fatalf("1.2.4 is fixed: %+v", res.Findings)
	}
}
