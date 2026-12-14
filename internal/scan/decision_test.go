package scan_test

import (
	"context"
	"testing"

	"github.com/omni-line/omni-audit/internal/ecosystem"
	"github.com/omni-line/omni-audit/internal/registry"

	"github.com/omni-line/omni-audit/internal/scan"
)

func TestRenameActionsOnlyUnambiguous(t *testing.T) {
	typo := func(eco, pkg string, dist int, sugg ...string) scan.Finding {
		return scan.Finding{Ecosystem: eco, Reason: scan.ReasonTyposquat, Package: pkg, Distance: dist, Suggestions: sugg}
	}
	unclaimed := func(eco, pkg string) scan.Finding {
		return scan.Finding{Ecosystem: eco, Reason: scan.ReasonUnclaimed, Package: pkg}
	}
	got := scan.RenameActions([]scan.Finding{
		// Renamed: unclaimed, one suggestion at distance 1, long enough.
		typo("pypi", "reqeusts", 1, "requests"), unclaimed("pypi", "reqeusts"),
		typo("pypi", "reqeusts", 1, "requests"),
		// Unclaimed but ambiguous.
		typo("pypi", "reqeustz", 2, "requests"), unclaimed("pypi", "reqeustz"),
		typo("npm", "lodahz", 1, "lodash", "loda"), unclaimed("npm", "lodahz"),
		// Unclaimed but short (defense in depth).
		typo("pypi", "authq", 1, "authy"), unclaimed("pypi", "authq"),
		// Claimed: real packages one edit from popular ones (#31) ...
		typo("pypi", "authx", 1, "authy"),
		typo("pypi", "ava-sdk", 1, "a2a-sdk"),
		typo("pypi", "anbutils", 1, "adbutils"),
		// ... and a published typosquat. A person picks the package.
		typo("npm", "crossenv", 1, "cross-env"),
		// Unclaimed in another ecosystem does not count.
		typo("npm", "dbsl-py", 1, "absl-py"), unclaimed("pypi", "dbsl-py"),
	})
	if len(got) != 1 || got[0].Package != "reqeusts" || got[0].Replacement != "requests" || got[0].Ecosystem != "pypi" {
		t.Fatalf("actions=%+v", got)
	}
}

// The registry answer decides: a name that exists is blocked but never
// renamed, a name that does not exist is renamed (#31).
func TestCheckRenameOnlyForUnclaimedNames(t *testing.T) {
	check := func(status registry.Status, name string) (*scan.Result, []scan.Action) {
		t.Helper()
		res, err := scan.Check(context.Background(), ecosystem.PyPI(&countingChecker{status: status}), []string{name},
			scan.Options{NoMalicious: true})
		if err != nil {
			t.Fatal(err)
		}
		return res, scan.RenameActions(res.Findings)
	}

	for _, name := range []string{"authx", "ava-sdk", "dbsl-py", "anbutils"} {
		res, actions := check(registry.Exists, name)
		if len(res.Findings) != 1 || res.Findings[0].Reason != scan.ReasonTyposquat || scan.Decide(res, "") != scan.DecisionBlock {
			t.Fatalf("%s: findings %+v", name, res.Findings)
		}
		if len(actions) != 0 {
			t.Fatalf("%s exists on the registry and got a rename: %+v", name, actions)
		}
	}

	res, actions := check(registry.NotFound, "reqeusts")
	if len(actions) != 1 || actions[0].Replacement != "requests" || actions[0].Confidence != scan.ConfidenceHigh {
		t.Fatalf("reqeusts: findings %+v actions %+v", res.Findings, actions)
	}

	// Lookup failed: the name might exist, so no rename.
	if _, actions := check(registry.Unknown, "reqeusts"); len(actions) != 0 {
		t.Fatalf("failed lookup got a rename: %+v", actions)
	}

	// Lookup skipped: nobody asked the registry, so no rename either.
	c := &countingChecker{status: registry.NotFound}
	res, err := scan.Check(context.Background(), ecosystem.PyPI(c), []string{"reqeusts"},
		scan.Options{NoMalicious: true, NoUnclaimed: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.calls) != 0 {
		t.Fatalf("NoUnclaimed still queried the registry: %v", c.calls)
	}
	if len(res.Findings) != 1 || res.Findings[0].Reason != scan.ReasonTyposquat {
		t.Fatalf("NoUnclaimed: findings %+v", res.Findings)
	}
	if actions := scan.RenameActions(res.Findings); len(actions) != 0 {
		t.Fatalf("NoUnclaimed got a rename: %+v", actions)
	}
}

func TestDecideHonorsMinSeverity(t *testing.T) {
	res := &scan.Result{Findings: []scan.Finding{{Severity: scan.SeverityLow, Reason: scan.ReasonUnclaimed}}}
	if scan.Decide(res, scan.SeverityHigh) != scan.DecisionAllow {
		t.Fatal("low finding should not block a high gate")
	}
	if scan.Decide(res, scan.SeverityLow) != scan.DecisionBlock {
		t.Fatal("low finding blocks a low gate")
	}
	incomplete := &scan.Result{Warnings: []scan.Warning{{Message: "timeout"}}}
	if scan.Decide(incomplete, "") != scan.DecisionUnknown {
		t.Fatal("incomplete without findings is unknown")
	}
	if scan.Decide(nil, "") != scan.DecisionUnknown {
		t.Fatal("nil is unknown")
	}
}

func TestFingerprintStableAndDistinct(t *testing.T) {
	a := scan.Finding{Ecosystem: "npm", Package: "left-pad", Manifest: "package.json", Reason: scan.ReasonUnclaimed}
	again := scan.Finding{Ecosystem: "npm", Package: "left-pad", Manifest: "package.json", Reason: scan.ReasonUnclaimed}
	b := a
	b.Reason = scan.ReasonTyposquat
	if scan.Fingerprint(a) == "" || scan.Fingerprint(a) != scan.Fingerprint(again) {
		t.Fatal("fingerprint should be stable")
	}
	if scan.Fingerprint(a) == scan.Fingerprint(b) {
		t.Fatal("reason is part of the fingerprint")
	}
	if scan.RuleID(scan.ReasonUnclaimed) != scan.RuleUnclaimed || scan.RuleID(scan.ReasonShadowRegistry) != scan.RuleShadowRegistry || scan.RuleID(scan.ReasonTyposquat) != scan.RuleTyposquat || scan.RuleID(scan.ReasonInstallHook) != scan.RuleInstallHook {
		t.Fatal("rule ids drifted")
	}
	if scan.ReportPath("") != "" {
		t.Fatal("name checks have no manifest path")
	}
}
