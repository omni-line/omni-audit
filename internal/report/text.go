package report

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/omni-line/omni-audit/internal/installhook"
	"github.com/omni-line/omni-audit/internal/scan"
)

// maxWarnings is how many warnings are printed without --verbose.
const maxWarnings = 10

func writeText(stdout, stderr io.Writer, res *scan.Result, opts Options) {
	c := NewPalette(opts.Color, opts.StdoutIsTTY)
	ec := NewPalette(opts.Color, opts.StderrIsTTY)
	showMarketing := shouldShowMarketing(opts)
	mw, mTTY := marketingWriter(stdout, stderr, opts)
	mc := NewPalette(opts.Color, mTTY)

	if showMarketing {
		fmt.Fprintln(mw, mc.BoldCyan(HeaderLine(opts.Version)))
		fmt.Fprintln(mw, mc.Dim(HeaderSubtitle()))
		fmt.Fprintln(mw)
	}

	unclaimed, shadow, typosquat, malicious, config, hooks, filesystem, integrity := splitFindings(res.Findings)
	if len(res.Findings) > 0 {
		if !opts.Quiet {
			writeFindingHeadlines(stdout, c, unclaimed, shadow, typosquat, malicious, config, hooks, filesystem, integrity)
			fmt.Fprintln(stdout)
		}
		writeFindingsTable(stdout, c, res.Findings, opts.Verbose)
		if !opts.Quiet {
			writeGuidance(stdout, c, unclaimed, shadow, typosquat, malicious, config, hooks, filesystem, integrity)
		}
	} else if !opts.Quiet {
		switch {
		case res.Stats.Manifests == 0 && res.Stats.Lockfiles == 0 && res.Stats.ConfigFiles == 0 && res.Stats.Packages == 0 && res.Stats.HookFiles == 0 && res.Stats.InstalledPackages == 0 && res.Stats.ScannedFiles == 0 && !hasCheck(res.Checks, scan.ReasonFilesystem) && !hasCheck(res.Checks, scan.ReasonIntegrity):
			fmt.Fprintln(stdout, c.BoldYellow("! No supported dependency manifests or lockfiles found."))
		case !res.Complete():
			if nameCheck(res) {
				fmt.Fprintln(stdout, c.BoldYellow("! No findings, but the registry lookup did not finish (see warnings)."))
			} else {
				fmt.Fprintln(stdout, c.BoldYellow("! No findings, but the scan is incomplete (see warnings)."))
			}
		default:
			fmt.Fprintln(stdout, c.BoldGreen("✓ "+cleanMessage(res.Checks)))
		}
	}
	if res.Decision != "" && !opts.Quiet {
		fmt.Fprintln(stdout, decisionLine(c, res.Decision))
	}

	if opts.Quiet {
		return
	}

	writeWarnings(stderr, ec, res.Warnings, opts.Verbose)

	fmt.Fprintln(stdout)
	summary := summaryLine(res.Stats)
	if res.Stats.Findings > 0 {
		fmt.Fprintln(stdout, c.BoldYellow(summary))
	} else {
		fmt.Fprintln(stdout, c.Dim(summary))
	}

	if showMarketing {
		fmt.Fprintln(mw)
		fmt.Fprintln(mw, colorFooter(mc, len(unclaimed), len(shadow), len(typosquat), len(malicious), len(config), len(hooks), len(filesystem), len(integrity)))
	}
}

func writeFindingHeadlines(w io.Writer, c Palette, unclaimed, shadow, typosquat, malicious, config, hooks, filesystem, integrity []scan.Finding) {
	if len(malicious) > 0 {
		fmt.Fprintln(w, c.BoldRed(fmt.Sprintf("✗ %s found", plural(len(malicious), "known malicious package", "known malicious packages"))))
	}
	if len(unclaimed) > 0 {
		fmt.Fprintln(w, c.BoldRed(fmt.Sprintf("✗ %s found", plural(len(unclaimed), "unclaimed package name", "unclaimed package names"))))
	}
	if len(typosquat) > 0 {
		fmt.Fprintln(w, c.BoldRed(fmt.Sprintf("✗ %s found", plural(len(typosquat), "suspected typosquat", "suspected typosquats"))))
	}
	if len(shadow) > 0 {
		fmt.Fprintln(w, c.BoldRed(fmt.Sprintf("✗ Audit failed: %s resolving outside your expected registry proxy",
			plural(len(shadow), "dependency", "dependencies"))))
	}
	if len(config) > 0 {
		fmt.Fprintln(w, c.BoldRed(fmt.Sprintf("✗ %s found", plural(len(config), "risky registry setting", "risky registry settings"))))
	}
	if len(hooks) > 0 {
		fmt.Fprintln(w, c.BoldRed(fmt.Sprintf("✗ %s found", plural(len(hooks), "install-hook finding", "install-hook findings"))))
	}
	if len(filesystem) > 0 {
		fmt.Fprintln(w, c.BoldRed(fmt.Sprintf("✗ %s found", plural(len(filesystem), "filesystem malware/injection finding", "filesystem malware/injection findings"))))
	}
	if len(integrity) > 0 {
		fmt.Fprintln(w, c.BoldRed(fmt.Sprintf("✗ %s found", plural(len(integrity), "integrity baseline drift", "integrity baseline drifts"))))
	}
}

type column struct {
	header string
	style  func(string) string
}

func writeFindingsTable(w io.Writer, c Palette, findings []scan.Finding, verbose bool) {
	cols := []column{
		{"SEVERITY", severityStyle(c)},
		{"ECOSYSTEM", c.Yellow},
		{"PACKAGE", c.Bold},
		{"VERSION", c.Dim},
		{"LOCATION", c.Cyan},
		{"SECTION", c.Dim},
		{"REASON", c.Dim},
	}
	rows := make([][]string, len(findings))
	for i, f := range findings {
		version := f.Version
		if version == "" {
			version = "-"
		}
		loc := f.Manifest
		if f.Line > 0 {
			loc += ":" + strconv.Itoa(f.Line)
		}
		if loc == "" {
			loc = "-"
		}
		sev := f.Severity
		if sev == "" {
			sev = scan.SeverityHigh
		}
		reason := f.Reason
		if reason == "" {
			reason = "-"
		}
		section := f.Group
		if f.Reason == scan.ReasonShadowRegistry && f.Registry != "" {
			section = f.Registry
		}
		rows[i] = []string{clean(sev), clean(f.Ecosystem), clean(f.Package), clean(version), clean(loc), clean(section), clean(reason)}
	}

	widths := make([]int, len(cols))
	for i, col := range cols {
		widths[i] = utf8.RuneCountInString(col.header)
	}
	for _, row := range rows {
		for i, cell := range row {
			if n := utf8.RuneCountInString(cell); n > widths[i] {
				widths[i] = n
			}
		}
	}

	line := func(cells []string, style func(i int, s string) string) string {
		var b strings.Builder
		b.WriteString("  ")
		for i, cell := range cells {
			if i > 0 {
				b.WriteString("  ")
			}
			pad := ""
			if i < len(cells)-1 {
				pad = strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell))
			}
			b.WriteString(style(i, cell))
			b.WriteString(pad)
		}
		return strings.TrimRight(b.String(), " ")
	}

	headers := make([]string, len(cols))
	for i, col := range cols {
		headers[i] = col.header
	}
	fmt.Fprintln(w, line(headers, func(_ int, s string) string { return c.Dim(s) }))
	for i, row := range rows {
		fmt.Fprintln(w, line(row, func(i int, s string) string { return cols[i].style(s) }))
		if verbose {
			f := findings[i]
			u := f.URL
			if f.ResolvedURL != "" {
				u = f.ResolvedURL
			}
			if (f.Reason == scan.ReasonTyposquat || f.Reason == scan.ReasonMalicious || f.Reason == scan.ReasonConfig || f.Reason == scan.ReasonInstallHook || f.Reason == scan.ReasonFilesystem || f.Reason == scan.ReasonIntegrity) && f.Message != "" {
				fmt.Fprintf(w, "  %s %s\n", c.Dim("↳"), c.Dim(clean(f.Message)))
			}
			if u != "" {
				fmt.Fprintf(w, "  %s %s\n", c.Dim("↳"), c.Dim(clean(u)))
			}
			if f.SuggestionURL != "" {
				fmt.Fprintf(w, "  %s %s\n", c.Dim("↳"), c.Dim("suggest: "+clean(f.SuggestionURL)))
			}
		}
	}
}

func writeGuidance(w io.Writer, c Palette, unclaimed, shadow, typosquat, malicious, config, hooks, filesystem, integrity []scan.Finding) {
	if len(malicious) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "These packages were published to a public registry as malware (OpenSSF MAL-")
		fmt.Fprintln(w, "advisories). Their install hooks run on install, so a machine that installed one")
		fmt.Fprintln(w, "may already have leaked its environment variables and tokens.")
	}
	if len(unclaimed) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Anyone can publish these names on the public registry. If a build resolves")
		fmt.Fprintln(w, "them there instead of your private source, it installs the publisher's code.")
	}
	if len(typosquat) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "These names are 1–2 edits away from popular packages. A single typo in a")
		fmt.Fprintln(w, "manifest can install malware that steals env vars and CI tokens.")
	}
	if len(shadow) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "These installs bypass your internal registry proxy and its security controls.")
		fmt.Fprintln(w, "Lockfiles that embed public registry URLs pull directly from the internet.")
	}
	if len(config) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "These package-manager settings let a public package replace an internal one,")
		fmt.Fprintln(w, "expose a registry credential, or fetch packages without verified TLS.")
	}
	if hookScripts, hookDrift := splitHooks(hooks); hookScripts || hookDrift {
		fmt.Fprintln(w)
		if hookScripts {
			fmt.Fprintln(w, "These install scripts download a payload, decode and execute code, or read")
			fmt.Fprintln(w, "credentials. They run when the package is installed, before the application starts.")
		}
		if hookDrift {
			fmt.Fprintln(w, "An installed package is missing from the lockfile, or is a different version")
			fmt.Fprintln(w, "than the one the lockfile pins.")
		}
	}
	if len(filesystem) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "These files look like webshells, backdoors, obfuscated payloads, disguised")
		fmt.Fprintln(w, "binaries, or Trojan Source Unicode. Quarantine them and restore from a trusted tree.")
	}
	if len(integrity) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "These paths differ from the integrity baseline (added, modified, or deleted).")
		fmt.Fprintln(w, "Unexpected drift on a deployed host may mean a planted or tampered file.")
	}

	type advice struct{ eco, text string }
	var tips []advice
	seen := map[string]bool{}
	width := 0
	add := func(eco, text string) {
		key := eco + "\x00" + text
		if text == "" || seen[key] {
			return
		}
		seen[key] = true
		tips = append(tips, advice{clean(eco), text})
		if n := utf8.RuneCountInString(eco); n > width {
			width = n
		}
	}
	if len(malicious) > 0 {
		add("malware", scan.RemediationMalicious)
	}
	for _, f := range unclaimed {
		add(f.Ecosystem, f.Remediation)
	}
	if len(typosquat) > 0 {
		add("typosquat", scan.RemediationTyposquat)
	}
	if len(shadow) > 0 {
		add("sources", scan.RemediationShadow)
	}
	for _, f := range config {
		add(f.Kind, f.Remediation)
	}
	for _, f := range hooks {
		add(f.Kind, f.Remediation)
	}
	for _, f := range filesystem {
		add(f.Kind, f.Remediation)
	}
	for _, f := range integrity {
		add(f.Kind, f.Remediation)
	}
	if len(tips) == 0 {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, c.Bold("How to fix"))
	for _, t := range tips {
		fmt.Fprintf(w, "  %s  %s\n", c.Yellow(t.eco+strings.Repeat(" ", width-utf8.RuneCountInString(t.eco))), t.text)
	}
}

func writeWarnings(w io.Writer, c Palette, warnings []scan.Warning, verbose bool) {
	if len(warnings) == 0 {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, c.BoldYellow(fmt.Sprintf("Warnings (%d) — results may be incomplete", len(warnings))))
	shown := warnings
	if !verbose && len(shown) > maxWarnings {
		shown = shown[:maxWarnings]
	}
	for _, wn := range shown {
		subject := clean(wn.Manifest)
		if wn.Package != "" {
			subject = fmt.Sprintf("%s %s (%s)", clean(wn.Ecosystem), clean(wn.Package), clean(wn.Manifest))
		}
		kind := wn.Kind
		if kind == "" {
			kind = "warn"
		}
		fmt.Fprintf(w, "  %s %s: %s\n", c.Yellow(kind), subject, clean(wn.Message))
	}
	if hidden := len(warnings) - len(shown); hidden > 0 {
		fmt.Fprintf(w, "  %s\n", c.Dim(fmt.Sprintf("… and %d more (use -v to show all)", hidden)))
	}
}

func nameCheck(res *scan.Result) bool {
	return res.Stats.Manifests == 0 && res.Stats.Lockfiles == 0 && res.Stats.Packages > 0
}

func decisionLine(c Palette, decision string) string {
	switch decision {
	case scan.DecisionBlock:
		return c.BoldRed("decision: block")
	case scan.DecisionUnknown:
		return c.BoldYellow("decision: unknown")
	default:
		return c.BoldGreen("decision: allow")
	}
}

func summaryLine(s scan.Stats) string {
	packages := plural(s.Packages, "package", "packages")
	if s.UniquePackages > 0 && s.UniquePackages != s.Packages {
		packages += fmt.Sprintf(" (%d unique)", s.UniquePackages)
	}
	if s.Manifests == 0 && s.Lockfiles == 0 && s.ResolvedPackages == 0 && s.Packages > 0 {
		parts := []string{
			"Checked " + packages,
			plural(s.Findings, "finding", "findings"),
			fmt.Sprintf("%d skipped", s.Skipped),
			plural(s.Errors, "error", "errors"),
		}
		return joinSummary(parts, s)
	}
	parts := []string{
		"Scanned " + plural(s.Manifests, "manifest", "manifests"),
	}
	if s.Lockfiles > 0 || s.ResolvedPackages > 0 {
		parts[0] += " · " + plural(s.Lockfiles, "lockfile", "lockfiles")
	}
	if s.ConfigFiles > 0 {
		parts[0] += " · " + plural(s.ConfigFiles, "config file", "config files")
	}
	if s.HookFiles > 0 {
		parts[0] += " · " + plural(s.HookFiles, "hook file", "hook files")
	}
	if s.InstalledPackages > 0 {
		parts[0] += " · " + plural(s.InstalledPackages, "installed package", "installed packages")
	}
	if s.ScannedFiles > 0 {
		parts[0] += " · " + plural(s.ScannedFiles, "scanned file", "scanned files")
	}
	parts = append(parts,
		packages,
		plural(s.Findings, "finding", "findings"),
		fmt.Sprintf("%d skipped", s.Skipped),
		plural(s.Errors, "error", "errors"),
	)
	if s.ResolvedPackages > 0 {
		parts = []string{
			parts[0],
			packages,
			plural(s.ResolvedPackages, "resolved dep", "resolved deps"),
			plural(s.Findings, "finding", "findings"),
			fmt.Sprintf("%d skipped", s.Skipped),
			plural(s.Errors, "error", "errors"),
		}
	}
	return joinSummary(parts, s)
}

func joinSummary(parts []string, s scan.Stats) string {
	if s.Suppressed > 0 {
		parts = append(parts, fmt.Sprintf("%d suppressed", s.Suppressed))
	}
	line := strings.Join(parts, " · ")
	if s.DurationMS > 0 {
		line += " in " + formatDuration(time.Duration(s.DurationMS)*time.Millisecond)
	}
	return line
}

func formatDuration(d time.Duration) string {
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(100 * time.Millisecond).String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func severityStyle(c Palette) func(string) string {
	return func(s string) string {
		switch s {
		case scan.SeverityCritical:
			return c.BoldRed(s)
		case scan.SeverityHigh:
			return c.BoldYellow(s)
		case scan.SeverityMedium:
			return c.Yellow(s)
		default:
			return c.Dim(s)
		}
	}
}

func splitFindings(findings []scan.Finding) (unclaimed, shadow, typosquat, malicious, config, hooks, filesystem, integrity []scan.Finding) {
	for _, f := range findings {
		switch f.Reason {
		case scan.ReasonShadowRegistry:
			shadow = append(shadow, f)
		case scan.ReasonTyposquat:
			typosquat = append(typosquat, f)
		case scan.ReasonMalicious:
			malicious = append(malicious, f)
		case scan.ReasonConfig:
			config = append(config, f)
		case scan.ReasonInstallHook:
			hooks = append(hooks, f)
		case scan.ReasonFilesystem:
			filesystem = append(filesystem, f)
		case scan.ReasonIntegrity:
			integrity = append(integrity, f)
		default:
			unclaimed = append(unclaimed, f)
		}
	}
	return unclaimed, shadow, typosquat, malicious, config, hooks, filesystem, integrity
}

func splitHooks(hooks []scan.Finding) (scripts, drift bool) {
	for _, f := range hooks {
		switch f.Kind {
		case installhook.KindNotInLockfile, installhook.KindVersionMismatch:
			drift = true
		default:
			scripts = true
		}
	}
	return scripts, drift
}

func colorFooter(c Palette, unclaimed, shadow, typosquat, malicious, config, hooks, filesystem, integrity int) string {
	plain := FooterText(unclaimed, shadow, typosquat, malicious, config, hooks, filesystem, integrity)
	if !c.Enabled() {
		return plain
	}
	lines := strings.Split(plain, "\n")
	out := make([]string, 0, len(lines))
	findingCount := unclaimed + shadow + typosquat + malicious + config + hooks + filesystem + integrity
	for i, line := range lines {
		switch {
		case i == 0 && strings.HasPrefix(line, "───"):
			out = append(out, c.Dim(line))
		case strings.Contains(line, "https://"):
			out = append(out, c.BoldCyan(line))
		case i == 1 && findingCount > 0:
			out = append(out, c.BoldYellow(line))
		case i == 1:
			out = append(out, c.Green(line))
		default:
			out = append(out, c.Dim(line))
		}
	}
	return strings.Join(out, "\n")
}

// checkNouns names what each check looks for, for the clean message.
var checkNouns = map[string]string{
	scan.ReasonMalicious:      "known malicious packages",
	scan.ReasonUnclaimed:      "unclaimed names",
	scan.ReasonTyposquat:      "typosquats",
	scan.ReasonShadowRegistry: "unexpected package sources",
	scan.ReasonConfig:         "risky registry settings",
	scan.ReasonInstallHook:    "install hooks",
	scan.ReasonFilesystem:     "filesystem malware or injection",
	scan.ReasonIntegrity:      "integrity baseline drift",
}

func hasCheck(checks []string, reason string) bool {
	for _, c := range checks {
		if c == reason {
			return true
		}
	}
	return false
}

// cleanMessage says which checks found nothing, e.g. "No typosquats or
// risky registry settings found." A nil checks list means every check ran.
func cleanMessage(checks []string) string {
	if checks == nil {
		checks = []string{scan.ReasonMalicious, scan.ReasonUnclaimed, scan.ReasonTyposquat, scan.ReasonShadowRegistry, scan.ReasonConfig, scan.ReasonInstallHook}
	}
	var nouns []string
	for _, c := range checks {
		if n, ok := checkNouns[c]; ok {
			nouns = append(nouns, n)
		}
	}
	switch len(nouns) {
	case 0:
		return "No checks ran."
	case 1:
		return "No " + nouns[0] + " found."
	case 2:
		return "No " + nouns[0] + " or " + nouns[1] + " found."
	}
	return "No " + strings.Join(nouns[:len(nouns)-1], ", ") + ", or " + nouns[len(nouns)-1] + " found."
}
