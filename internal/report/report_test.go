package report_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/omni-line/omni-audit/internal/installhook"
	"github.com/omni-line/omni-audit/internal/regconfig"
	"github.com/omni-line/omni-audit/internal/report"
	"github.com/omni-line/omni-audit/internal/scan"
)

func write(t *testing.T, res *scan.Result, opts report.Options) (string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	if opts.Version == "" {
		opts.Version = "0.1.0"
	}
	if opts.Color == "" {
		opts.Color = report.ColorNever
	}
	if err := report.Write(&out, &errBuf, res, opts); err != nil {
		t.Fatal(err)
	}
	return out.String(), errBuf.String()
}

func oneFinding() *scan.Result {
	return &scan.Result{
		Findings: []scan.Finding{{
			Ecosystem:   "npm",
			Package:     "@acme/secret-pkg",
			Version:     "1.0.0",
			Manifest:    "apps/web/package.json",
			Line:        12,
			Group:       "devDependencies",
			Reason:      scan.ReasonUnclaimed,
			Registry:    "registry.npmjs.org",
			URL:         "https://www.npmjs.com/package/@acme/secret-pkg",
			Remediation: "Claim the scope.",
		}},
		Stats: scan.Stats{Manifests: 1, Packages: 3, UniquePackages: 3, Findings: 1, DurationMS: 1234},
	}
}

func TestTextIncludesMarketing(t *testing.T) {
	res := &scan.Result{Stats: scan.Stats{Manifests: 1, Packages: 1}}
	text, _ := write(t, res, report.Options{
		Format:      report.FormatText,
		ForceMarket: true,
		StdoutIsTTY: true,
		StderrIsTTY: true,
	})
	for _, want := range []string{
		"omni-audit v0.1.0",
		"one registry for every package",
		"https://omniline.app",
		"omniline.app/docs",
		"Kept clean",
		"safe place for your supply chain",
		"✓ No known malicious packages, unclaimed names, typosquats, unexpected package sources, risky registry settings, or install hooks found.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}

func TestHeaderDoesNotDoubleVPrefix(t *testing.T) {
	text, _ := write(t, &scan.Result{}, report.Options{Format: report.FormatText, ForceMarket: true, Version: "v1.2.3"})
	if strings.Contains(text, "vv1.2.3") || !strings.Contains(text, "v1.2.3") {
		t.Fatalf("bad header: %s", text)
	}
}

func TestTextFindingDetails(t *testing.T) {
	text, errText := write(t, oneFinding(), report.Options{
		Format:      report.FormatText,
		NoMarketing: true,
		StdoutIsTTY: true,
		StderrIsTTY: true,
	})
	all := text + errText
	if strings.Contains(all, "omniline.app") || strings.Contains(all, "Omni Line") {
		t.Fatalf("marketing should be suppressed: %s", all)
	}
	for _, want := range []string{
		"✗ 1 unclaimed package name found",
		"SEVERITY", "ECOSYSTEM", "PACKAGE", "LOCATION", "REASON",
		"@acme/secret-pkg",
		"apps/web/package.json:12",
		"devDependencies",
		"unclaimed",
		"How to fix",
		"Claim the scope.",
		"Scanned 1 manifest · 3 packages · 1 finding · 0 skipped · 0 errors in 1.2s",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "https://www.npmjs.com") {
		t.Error("package URL should only be shown with --verbose")
	}

	verbose, _ := write(t, oneFinding(), report.Options{Format: report.FormatText, NoMarketing: true, Verbose: true})
	if !strings.Contains(verbose, "https://www.npmjs.com/package/@acme/secret-pkg") {
		t.Errorf("verbose should show package URL:\n%s", verbose)
	}
}

func TestTextTableAligned(t *testing.T) {
	res := oneFinding()
	res.Findings = append(res.Findings, scan.Finding{
		Ecosystem: "composer", Package: "a/b", Manifest: "composer.json", Reason: scan.ReasonUnclaimed,
	})
	text, _ := write(t, res, report.Options{Format: report.FormatText, NoMarketing: true, Quiet: true})
	lines := strings.Split(strings.Trim(text, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("quiet should print only the table, got:\n%s", text)
	}
	col := strings.Index(lines[0], "PACKAGE")
	for _, l := range lines[1:] {
		if l[col-2:col] != "  " || l[col] == ' ' {
			t.Fatalf("PACKAGE column misaligned at %d:\n%s", col, text)
		}
	}
}

func TestQuietSuppressesMarketing(t *testing.T) {
	text, errText := write(t, &scan.Result{}, report.Options{
		Format:      report.FormatText,
		Quiet:       true,
		ForceMarket: true,
		StdoutIsTTY: true,
		StderrIsTTY: true,
	})
	if strings.Contains(text+errText, "omniline.app") {
		t.Fatal("quiet should suppress marketing")
	}
}

func TestTextSanitizesUntrustedValues(t *testing.T) {
	res := oneFinding()
	res.Findings[0].Package = "evil\x1b]52;c;cGF5bG9hZA==\x07pkg\u202e"
	res.Warnings = []scan.Warning{{Kind: scan.WarnManifest, Manifest: "x\x1b[2Jy", Message: "bad\rline"}}
	text, errText := write(t, res, report.Options{Format: report.FormatText, NoMarketing: true})
	all := text + errText
	if strings.ContainsAny(all, "\x1b\x07\r\u202e") {
		t.Fatalf("control characters leaked: %q", all)
	}
	if !strings.Contains(all, `evil\u001b]52`) || !strings.Contains(all, `\u202e`) {
		t.Fatalf("expected escaped form: %q", all)
	}
}

func TestIncompleteScanIsNotReportedClean(t *testing.T) {
	res := &scan.Result{
		Warnings: []scan.Warning{{Kind: scan.WarnRegistry, Ecosystem: "npm", Package: "x", Manifest: "package.json", Message: "timeout"}},
		Stats:    scan.Stats{Manifests: 1, Packages: 1, Errors: 1},
	}
	text, errText := write(t, res, report.Options{Format: report.FormatText, NoMarketing: true})
	if strings.Contains(text, "✓") || !strings.Contains(text, "incomplete") {
		t.Fatalf("incomplete scan shown as clean:\n%s", text)
	}
	if !strings.Contains(errText, "registry npm x (package.json): timeout") {
		t.Fatalf("warning missing on stderr:\n%s", errText)
	}
}

func TestWarningsTruncatedWithoutVerbose(t *testing.T) {
	res := &scan.Result{Stats: scan.Stats{Manifests: 1}}
	for i := 0; i < 25; i++ {
		res.Warnings = append(res.Warnings, scan.Warning{Kind: scan.WarnRegistry, Package: fmt.Sprintf("p%d", i), Message: "x"})
	}
	_, errText := write(t, res, report.Options{Format: report.FormatText, NoMarketing: true})
	if !strings.Contains(errText, "and 15 more") {
		t.Fatalf("expected truncation:\n%s", errText)
	}
	_, errText = write(t, res, report.Options{Format: report.FormatText, NoMarketing: true, Verbose: true})
	if strings.Contains(errText, "more") || !strings.Contains(errText, "p24") {
		t.Fatalf("verbose should show all:\n%s", errText)
	}
}

func TestNoManifestsMessage(t *testing.T) {
	text, _ := write(t, &scan.Result{}, report.Options{Format: report.FormatText, NoMarketing: true})
	if !strings.Contains(text, "No supported dependency manifests or lockfiles found") {
		t.Fatalf("got:\n%s", text)
	}
}

func TestShadowRegistryFinding(t *testing.T) {
	res := &scan.Result{
		Findings: []scan.Finding{{
			Ecosystem:   "npm",
			Package:     "lodash",
			Version:     "4.17.21",
			Manifest:    "package-lock.json",
			Line:        42,
			Group:       "resolved",
			Reason:      scan.ReasonShadowRegistry,
			Severity:    scan.SeverityHigh,
			Registry:    "registry.npmjs.org",
			URL:         "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
			ResolvedURL: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
			Remediation: scan.RemediationShadow,
		}},
		Stats: scan.Stats{Manifests: 1, Lockfiles: 1, Packages: 1, ResolvedPackages: 1, Findings: 1},
	}
	text, _ := write(t, res, report.Options{Format: report.FormatText, NoMarketing: true})
	for _, want := range []string{
		"Audit failed",
		"shadow_registry",
		"registry.npmjs.org",
		"bypass your internal registry proxy",
		"sources",
		"SEVERITY",
		"REASON",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}

	out, _ := write(t, res, report.Options{Format: report.FormatSARIF})
	if !strings.Contains(out, `"ruleId": "OA002"`) {
		t.Fatalf("SARIF should use OA002:\n%s", out)
	}
}

func TestJSONDocument(t *testing.T) {
	out, _ := write(t, oneFinding(), report.Options{Format: report.FormatJSON})
	var doc report.JSONDocument
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != report.SchemaVersion || !doc.Complete {
		t.Fatalf("doc header: %+v", doc)
	}
	if doc.Sponsor == nil || doc.Sponsor.URL != "https://omniline.app" || doc.Sponsor.DocsURL != "https://omniline.app/docs" {
		t.Fatalf("expected sponsor: %+v", doc.Sponsor)
	}
	f := doc.Findings[0]
	if f.Line != 12 || f.Group != "devDependencies" || f.URL == "" || f.Reason != "unclaimed" {
		t.Fatalf("finding: %+v", f)
	}
	if f.ID != scan.RuleUnclaimed || f.Fingerprint == "" || f.Fingerprint != scan.Fingerprint(oneFinding().Findings[0]) {
		t.Fatalf("id/fingerprint: %+v", f)
	}

	// Stable fields used by CI must stay present.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"findings", "stats", "sponsor", "version"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing top-level %q", k)
		}
	}

	out, _ = write(t, &scan.Result{}, report.Options{Format: report.FormatJSON, NoMarketing: true})
	doc = report.JSONDocument{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Sponsor != nil || doc.Findings == nil {
		t.Fatalf("sponsor should be omitted and findings an empty array: %s", out)
	}
}

func TestSARIF(t *testing.T) {
	res := oneFinding()
	res.Warnings = []scan.Warning{{Kind: scan.WarnRegistry, Ecosystem: "npm", Package: "x", Manifest: "package.json", Message: "timeout"}}
	out, _ := write(t, res, report.Options{Format: report.FormatSARIF, Version: "v0.3.0"})
	if strings.Contains(out, "omniline.app") {
		t.Fatal("SARIF must not contain marketing")
	}

	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					Rules   []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Invocations []struct {
				ExecutionSuccessful bool              `json:"executionSuccessful"`
				Notifications       []json.RawMessage `json:"toolExecutionNotifications"`
			} `json:"invocations"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	if doc.Version != "2.1.0" || run.Tool.Driver.Name != "omni-audit" || run.Tool.Driver.Version != "0.3.0" {
		t.Fatalf("header: %+v", doc)
	}
	if len(run.Results) != 1 || run.Results[0].RuleID != run.Tool.Driver.Rules[0].ID || run.Results[0].Level != "error" {
		t.Fatalf("results: %+v", run.Results)
	}
	loc := run.Results[0].Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "apps/web/package.json" || loc.Region.StartLine != 12 {
		t.Fatalf("location: %+v", loc)
	}
	if len(run.Results[0].PartialFingerprints) == 0 {
		t.Fatal("missing fingerprint")
	}
	if run.Invocations[0].ExecutionSuccessful || len(run.Invocations[0].Notifications) != 1 {
		t.Fatalf("invocation: %+v", run.Invocations[0])
	}
	jsonOut, _ := write(t, oneFinding(), report.Options{Format: report.FormatJSON, NoMarketing: true})
	var jsonDoc report.JSONDocument
	if err := json.Unmarshal([]byte(jsonOut), &jsonDoc); err != nil {
		t.Fatal(err)
	}
	if jsonDoc.Findings[0].Fingerprint != run.Results[0].PartialFingerprints["omniAudit/v1"] {
		t.Fatalf("json fingerprint %s != sarif %v", jsonDoc.Findings[0].Fingerprint, run.Results[0].PartialFingerprints)
	}
}

func TestSharpCTAOnFindings(t *testing.T) {
	text, _ := write(t, oneFinding(), report.Options{
		Format:      report.FormatText,
		Version:     "dev",
		ForceMarket: true,
	})
	for _, want := range []string{"Unclaimed names can be published", "Host your internal packages on Omni Line", "One UI, one API, your infrastructure"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestMarketingGoesToStderrWhenStdoutPiped(t *testing.T) {
	out, errText := write(t, oneFinding(), report.Options{Format: report.FormatText, StderrIsTTY: true})
	if strings.Contains(out, "omniline.app") || !strings.Contains(errText, "omniline.app") {
		t.Fatalf("stdout=%q stderr=%q", out, errText)
	}
}

func TestColorModes(t *testing.T) {
	out, _ := write(t, oneFinding(), report.Options{Format: report.FormatText, NoMarketing: true, Color: report.ColorAlways})
	if !strings.Contains(out, "\033[") {
		t.Fatalf("expected ANSI codes with --color always: %q", out)
	}
	out, _ = write(t, oneFinding(), report.Options{Format: report.FormatText, ForceMarket: true, StdoutIsTTY: true, Color: report.ColorNever})
	if strings.Contains(out, "\033[") {
		t.Fatalf("did not expect ANSI with --color never: %q", out)
	}
}

func TestExitCode(t *testing.T) {
	clean := &scan.Result{}
	incomplete := &scan.Result{Warnings: []scan.Warning{{Message: "x"}}}
	findings := oneFinding()
	both := oneFinding()
	both.Warnings = incomplete.Warnings

	cases := []struct {
		name   string
		res    *scan.Result
		policy report.Policy
		want   int
	}{
		{"clean", clean, report.Policy{FailOnFindings: true, Strict: true}, report.ExitOK},
		{"findings", findings, report.Policy{FailOnFindings: true}, report.ExitFindings},
		{"findings fail-on none", findings, report.Policy{}, report.ExitOK},
		{"incomplete lenient", incomplete, report.Policy{FailOnFindings: true}, report.ExitOK},
		{"incomplete strict", incomplete, report.Policy{FailOnFindings: true, Strict: true}, report.ExitError},
		{"findings win over incomplete", both, report.Policy{FailOnFindings: true, Strict: true}, report.ExitFindings},
		{"min-severity filters low", &scan.Result{Findings: []scan.Finding{{Severity: scan.SeverityLow, Package: "x"}}}, report.Policy{FailOnFindings: true, MinSeverity: scan.SeverityHigh}, report.ExitOK},
		{"min-severity keeps critical", &scan.Result{Findings: []scan.Finding{{Severity: scan.SeverityCritical, Package: "x"}}}, report.Policy{FailOnFindings: true, MinSeverity: scan.SeverityHigh}, report.ExitFindings},
		{"nil", nil, report.Policy{}, report.ExitError},
		{"unknown fails", incomplete, report.Policy{UnknownFails: true}, report.ExitError},
		{"findings win over unknown", both, report.Policy{FailOnFindings: true, UnknownFails: true}, report.ExitFindings},
	}
	for _, tc := range cases {
		if got := report.ExitCode(tc.res, tc.policy); got != tc.want {
			t.Errorf("%s: exit=%d want %d", tc.name, got, tc.want)
		}
	}
}

func TestAgentDecisionJSON(t *testing.T) {
	res := &scan.Result{
		Decision: scan.DecisionBlock,
		Findings: []scan.Finding{{
			Ecosystem:   "npm",
			Package:     "crossenv",
			Manifest:    "package.json",
			Line:        4,
			Reason:      scan.ReasonTyposquat,
			Severity:    scan.SeverityCritical,
			Distance:    1,
			Suggestions: []string{"cross-env"},
		}, {
			Ecosystem: "npm",
			Package:   "crossenv",
			Manifest:  "package.json",
			Line:      4,
			Reason:    scan.ReasonUnclaimed,
			Severity:  scan.SeverityCritical,
		}},
	}
	out, _ := write(t, res, report.Options{Format: report.FormatJSON, Compact: true, NoMarketing: true})
	if strings.Contains(out, "\n  ") || strings.Contains(out, "sponsor") {
		t.Fatalf("expected compact JSON:\n%s", out)
	}
	for _, want := range []string{
		`"decision":"block"`,
		`"id":"OA003"`,
		`"type":"rename"`,
		`"replacement":"cross-env"`,
		`"confidence":"high"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %s", want, out)
		}
	}
}

func TestParseFormat(t *testing.T) {
	for _, f := range []string{"text", "json", "sarif"} {
		if _, err := report.ParseFormat(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	if _, err := report.ParseFormat("xml"); err == nil {
		t.Error("expected error")
	}
}

func maliciousFinding() *scan.Result {
	return &scan.Result{
		Findings: []scan.Finding{{
			Ecosystem:   "npm",
			Package:     "@oku-ui/presence",
			Version:     "0.6.2",
			Manifest:    "package-lock.json",
			Line:        7,
			Group:       "resolved",
			Reason:      scan.ReasonMalicious,
			Severity:    scan.SeverityCritical,
			URL:         "https://osv.dev/vulnerability/MAL-2025-191265",
			IDs:         []string{"MAL-2025-191265"},
			Campaign:    "shai-hulud",
			Remediation: scan.RemediationMalicious,
			Message:     `npm package "@oku-ui/presence" is a known malicious package (MAL-2025-191265)`,
		}},
		Stats: scan.Stats{Manifests: 1, Lockfiles: 1, Packages: 1, UniquePackages: 1, Findings: 1},
	}
}

func TestMaliciousFindingText(t *testing.T) {
	out, _ := write(t, maliciousFinding(), report.Options{Verbose: true, ForceMarket: true})
	for _, want := range []string{
		"✗ 1 known malicious package found",
		"malicious",
		"package-lock.json:7",
		"published to a public registry as malware",
		"malware",
		scan.RemediationMalicious,
		"is a known malicious package (MAL-2025-191265)",
		"blocks MAL- packages at install time",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestMaliciousFindingSARIF(t *testing.T) {
	out, _ := write(t, maliciousFinding(), report.Options{Format: report.FormatSARIF})
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID     string            `json:"ruleId"`
				Level      string            `json:"level"`
				Properties map[string]string `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	rules := make([]string, 0, len(run.Tool.Driver.Rules))
	for _, r := range run.Tool.Driver.Rules {
		rules = append(rules, r.ID)
	}
	if fmt.Sprint(rules) != "[OA001 OA002 OA003 OA004 OA005 OA006 OA007 OA008]" {
		t.Fatalf("rules = %v", rules)
	}
	r := run.Results[0]
	if r.RuleID != "OA004" || r.Level != "error" || r.Properties["ids"] != "MAL-2025-191265" || r.Properties["campaign"] != "shai-hulud" {
		t.Fatalf("result = %+v", r)
	}
}

func configFinding() *scan.Result {
	return &scan.Result{
		Findings: []scan.Finding{{
			Ecosystem:   "pypi",
			Package:     "--extra-index-url",
			Manifest:    "Dockerfile",
			Line:        3,
			Group:       regconfig.RiskExtraIndex,
			Kind:        regconfig.RiskExtraIndex,
			Reason:      scan.ReasonConfig,
			Severity:    scan.SeverityHigh,
			Remediation: regconfig.Remediation(regconfig.RiskExtraIndex),
			Message:     "install command uses --extra-index-url: pip queries every index",
		}},
		Stats: scan.Stats{Manifests: 0, ConfigFiles: 1, Findings: 1},
	}
}

func TestConfigFindingText(t *testing.T) {
	out, _ := write(t, configFinding(), report.Options{Verbose: true, ForceMarket: true})
	for _, want := range []string{
		"✗ 1 risky registry setting found",
		"Dockerfile:3",
		"extra_index",
		"registry_config",
		"↳ install command uses --extra-index-url",
		"let a public package replace an internal one",
		regconfig.Remediation(regconfig.RiskExtraIndex),
		"1 config file",
		"Extra indexes, non-canonical repositories",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestConfigFindingSARIF(t *testing.T) {
	out, _ := write(t, configFinding(), report.Options{Format: report.FormatSARIF})
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID     string                `json:"ruleId"`
				Message    struct{ Text string } `json:"message"`
				Properties map[string]string     `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	r := doc.Runs[0].Results[0]
	if r.RuleID != "OA005" || r.Properties["kind"] != regconfig.RiskExtraIndex ||
		!strings.HasPrefix(r.Message.Text, `pypi setting "--extra-index-url": install command uses`) {
		t.Fatalf("result = %+v", r)
	}
}

func TestInstallHookFindingText(t *testing.T) {
	res := &scan.Result{
		Findings: []scan.Finding{{
			Ecosystem:   "npm",
			Package:     "left-pad",
			Version:     "9.9.9",
			Manifest:    "node_modules/left-pad/package.json",
			Line:        4,
			Group:       "postinstall",
			Kind:        installhook.KindShell,
			Reason:      scan.ReasonInstallHook,
			Severity:    scan.SeverityHigh,
			Message:     installhook.Message(installhook.KindShell),
			Remediation: installhook.Remediation(installhook.KindShell),
		}},
		Stats: scan.Stats{Manifests: 1, HookFiles: 1, Findings: 1},
	}
	out, _ := write(t, res, report.Options{Verbose: true, NoMarketing: true})
	for _, want := range []string{
		"✗ 1 install-hook finding found",
		"install_hook",
		"shell_exec",
		"postinstall",
		installhook.Message(installhook.KindShell),
		"1 hook file",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestFooterMixedConfig(t *testing.T) {
	if got := report.FooterText(1, 0, 0, 0, 1, 0, 0, 0); !strings.Contains(got, "Unclaimed names, typosquats") {
		t.Fatalf("mixed footer = %q", got)
	}
}
