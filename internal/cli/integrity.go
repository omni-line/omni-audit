package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/omni-line/omni-audit/internal/integrity"
	"github.com/omni-line/omni-audit/internal/match"
	"github.com/omni-line/omni-audit/internal/report"
	"github.com/omni-line/omni-audit/internal/scan"
	"github.com/omni-line/omni-audit/internal/version"
)

func runIntegrity(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: integrity requires a subcommand: init or check")
		integrityUsage(stderr)
		return report.ExitError
	}
	switch args[0] {
	case "init":
		return runIntegrityInit(args[1:], stdout, stderr)
	case "check":
		return runIntegrityCheck(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		integrityUsage(stderr)
		return report.ExitOK
	default:
		fmt.Fprintf(stderr, "error: unknown integrity subcommand %q (want init|check)\n", args[0])
		return report.ExitError
	}
}

func runIntegrityInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("omni-audit integrity init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("output", integrity.DefaultManifestName, "baseline manifest path to write")
	var exclude stringList
	fs.Var(&exclude, "exclude", "path globs or directory names to skip (repeatable or comma-separated)")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage:
  omni-audit integrity init [path] [flags]

Write a deterministic SHA-256 baseline of the directory tree.

Flags:
`)
		fs.PrintDefaults()
	}
	flagArgs, positional, err := splitArgs(fs, args)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	root := "."
	switch len(positional) {
	case 0:
	case 1:
		root = positional[0]
	default:
		fmt.Fprintln(stderr, "error: too many path arguments (want at most one)")
		return report.ExitError
	}
	ex, err := match.Compile(exclude...)
	if err != nil {
		fmt.Fprintf(stderr, "error: --exclude: %v\n", err)
		return report.ExitError
	}
	out := *outPath
	if !filepath.IsAbs(out) {
		out = filepath.Join(root, out)
	}
	man, err := integrity.Init(root, integrity.Options{
		Exclude: ex,
		SkipRel: relUnderRoot(root, out),
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	f, err := os.Create(out)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	defer f.Close()
	if err := integrity.WriteManifest(f, man); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	fmt.Fprintf(stdout, "wrote %s (%d files)\n", out, len(man.Entries))
	return report.ExitOK
}

func runIntegrityCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("omni-audit integrity check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	manifestPath := fs.String("manifest", integrity.DefaultManifestName, "baseline manifest to verify against")
	format := fs.String("format", "text", "output format: text|json|sarif")
	failOn := fs.String("fail-on", "any", "when to exit 1: any|none")
	minSeverity := fs.String("min-severity", "low", "minimum finding severity that fails the build: low|medium|high|critical")
	colorMode := fs.String("color", "auto", "color output: auto|always|never")
	quiet := fs.Bool("q", false, "findings only")
	quietLong := fs.Bool("quiet", false, "alias for -q")
	noMarketing := fs.Bool("no-marketing", false, "hide Omni Line CTA / JSON sponsor")
	forceMarket := fs.Bool("marketing", false, "force marketing even when non-TTY")
	verbose := fs.Bool("v", false, "verbose")
	verboseLong := fs.Bool("verbose", false, "alias for -v")
	agent := fs.Bool("agent", false, "compact JSON for agents")
	var exclude stringList
	fs.Var(&exclude, "exclude", "path globs or directory names to skip (repeatable or comma-separated)")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage:
  omni-audit integrity check [path] [flags]

Compare a directory tree to a SHA-256 baseline and report added, modified,
and deleted files.

Flags:
`)
		fs.PrintDefaults()
	}
	flagArgs, positional, err := splitArgs(fs, args)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	root := "."
	switch len(positional) {
	case 0:
	case 1:
		root = positional[0]
	default:
		fmt.Fprintln(stderr, "error: too many path arguments (want at most one)")
		return report.ExitError
	}
	ex, err := match.Compile(exclude...)
	if err != nil {
		fmt.Fprintf(stderr, "error: --exclude: %v\n", err)
		return report.ExitError
	}

	cfg := config{
		root:        root,
		failAny:     true,
		minSeverity: scan.SeverityLow,
		quiet:       *quiet || *quietLong,
		verbose:     *verbose || *verboseLong,
		noMarketing: *noMarketing || noMarketingEnv(),
		forceMarket: *forceMarket,
		exclude:     ex,
	}
	switch strings.ToLower(*failOn) {
	case "any":
		cfg.failAny = true
	case "none":
		cfg.failAny = false
	default:
		fmt.Fprintf(stderr, "error: invalid --fail-on %q (want any|none)\n", *failOn)
		return report.ExitError
	}
	if cfg.minSeverity, err = scan.ParseSeverity(strings.ToLower(*minSeverity)); err != nil {
		fmt.Fprintf(stderr, "error: invalid --min-severity %q\n", *minSeverity)
		return report.ExitError
	}
	if cfg.format, err = report.ParseFormat(strings.ToLower(*format)); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	if cfg.color, err = report.ParseColorMode(*colorMode); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	if err := applyAgent(fs, &cfg, *agent); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}

	manFile := *manifestPath
	if !filepath.IsAbs(manFile) {
		candidate := filepath.Join(root, manFile)
		if _, err := os.Stat(candidate); err == nil {
			manFile = candidate
		}
	}
	f, err := os.Open(manFile)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	defer f.Close()
	baseline, err := integrity.ReadManifest(f)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	diffs, err := integrity.Check(root, baseline, integrity.Options{
		Exclude: ex,
		SkipRel: relUnderRoot(root, manFile),
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	var mapped []scan.IntegrityDiff
	for _, d := range diffs {
		mapped = append(mapped, scan.IntegrityDiff{
			Kind: d.Kind, Path: d.Path, Expected: d.Expected, Actual: d.Actual,
		})
	}
	res := scan.IntegrityScan(mapped)
	if err := prepare(res, cfg); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	if err := writeReport(stdout, stderr, res, version.String(), cfg); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	return report.ExitCode(res, report.Policy{
		FailOnFindings: cfg.failAny,
		MinSeverity:    cfg.minSeverity,
	})
}

func integrityUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  omni-audit integrity init [path] [flags]
  omni-audit integrity check [path] [flags]

Generate or verify a deterministic SHA-256 baseline of a directory tree.
Skips VCS metadata and language caches (not vendor/dist/build/node_modules),
plus any --exclude patterns. The manifest file itself is omitted by exact
path when it lives under the scan root. Works offline without a .git directory.
`)
}

// relUnderRoot returns path relative to root with slash separators when path
// resolves inside root; otherwise "".
func relUnderRoot(root, path string) string {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return ""
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return filepath.ToSlash(rel)
}
