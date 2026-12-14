package scan_test

import (
	"context"
	"testing"

	"github.com/omni-line/omni-audit/internal/ecosystem"
	"github.com/omni-line/omni-audit/internal/registry"

	"github.com/omni-line/omni-audit/internal/scan"
)

func TestRenameActionsOnlyUnambiguous(t *testing.T) {
	got := scan.RenameActions([]scan.Finding{
		{Ecosystem: "npm", Reason: scan.ReasonTyposquat, Package: "crossenv", Distance: 1, Suggestions: []string{"cross-env"}},
		{Ecosystem: "npm", Reason: scan.ReasonTyposquat, Package: "crossenv", Distance: 1, Suggestions: []string{"cross-env"}},
		{Ecosystem: "pypi", Reason: scan.ReasonTyposquat, Package: "reqeusts", Distance: 2, Suggestions: []string{"requests"}},
		{Ecosystem: "npm", Reason: scan.ReasonTyposquat, Package: "lodahs", Distance: 1, Suggestions: []string{"lodash", "loda"}},
		{Ecosystem: "npm", Reason: scan.ReasonUnclaimed, Package: "x", Distance: 1, Suggestions: []string{"y"}},
		// Short names: one edit apart is common between real packages.
		{Ecosystem: "pypi", Reason: scan.ReasonTyposquat, Package: "authx", Distance: 1, Suggestions: []string{"authy"}},
		{Ecosystem: "npm", Reason: scan.ReasonTyposquat, Package: "@a/b-c", Distance: 1, Suggestions: []string{"@a/b-d"}},
	})
	if len(got) != 1 || got[0].Package != "crossenv" || got[0].Replacement != "cross-env" || got[0].Ecosystem != "npm" {
		t.Fatalf("actions=%+v", got)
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

// authx is a real PyPI package one edit from authy, a different one. The
// finding stays, so the name is blocked for a person to judge, but no agent
// may swap it on its own (#31).
func TestCheckShortTyposquatHasNoRename(t *testing.T) {
	res, err := scan.Check(context.Background(), ecosystem.PyPI(&countingChecker{status: registry.Exists}), []string{"authx"},
		scan.Options{NoMalicious: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Reason != scan.ReasonTyposquat {
		t.Fatalf("findings: %+v", res.Findings)
	}
	if scan.Decide(res, "") != scan.DecisionBlock {
		t.Fatalf("decision = %s", scan.Decide(res, ""))
	}
	if a := scan.RenameActions(res.Findings); len(a) != 0 {
		t.Fatalf("short name got a rename: %+v", a)
	}

	// A longer name one edit from a popular package keeps its rename.
	res, err = scan.Check(context.Background(), ecosystem.PyPI(&countingChecker{status: registry.Exists}), []string{"reqeusts"},
		scan.Options{NoMalicious: true, MaxDistance: 1})
	if err != nil {
		t.Fatal(err)
	}
	if a := scan.RenameActions(res.Findings); len(a) != 1 || a[0].Replacement != "requests" {
		t.Fatalf("reqeusts: findings %+v actions %+v", res.Findings, a)
	}
}
