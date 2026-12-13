package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/omni-line/omni-audit/internal/filescan"
	"github.com/omni-line/omni-audit/internal/match"
	"github.com/omni-line/omni-audit/internal/report"
	"github.com/omni-line/omni-audit/internal/scan"
	"github.com/omni-line/omni-audit/internal/version"
)

func runFilescan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	_ = ctx
	cfg, showVersion, err := parseFilescan(args, stderr)
	switch {
	case errors.Is(err, errHelp):
		return report.ExitOK
	case err != nil:
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	case showVersion:
		fmt.Fprintln(stdout, version.String())
		return report.ExitOK
	}

	ver := version.String()
	res, err := scan.FilesystemScan(cfg.root, scan.Options{
		Exclude:      cfg.exclude,
		CustomHashes: cfg.customHashes,
		Filesystem:   true,
	})
	if err != nil {
		return fail(stderr, err)
	}
	if err := prepare(res, cfg); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	if err := writeReport(stdout, stderr, res, ver, cfg); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return report.ExitError
	}
	return report.ExitCode(res, report.Policy{
		FailOnFindings: cfg.failAny,
		Strict:         cfg.strict,
		MinSeverity:    cfg.minSeverity,
	})
}

func parseFilescan(args []string, stderr io.Writer) (cfg config, showVersion bool, err error) {
	fs := flag.NewFlagSet("omni-audit filescan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		format      = fs.String("format", "text", "output format: text|json|sarif")
		failOn      = fs.String("fail-on", "any", "when to exit 1: any|none")
		strict      = fs.Bool("strict", false, "exit 2 if any path could not be scanned")
		minSeverity = fs.String("min-severity", "low", "minimum finding severity that fails the build: low|medium|high|critical")
		colorMode   = fs.String("color", "auto", "color output: auto|always|never")
		quiet       = fs.Bool("q", false, "findings only; suppress banner, warnings, summary, and marketing")
		quietLong   = fs.Bool("quiet", false, "alias for -q")
		noMarketing = fs.Bool("no-marketing", false, "hide Omni Line CTA / JSON sponsor")
		forceMarket = fs.Bool("marketing", false, "force marketing even when non-TTY")
		verbose     = fs.Bool("v", false, "verbose: show messages and all warnings")
		verboseLong = fs.Bool("verbose", false, "alias for -v")
		versionFlag = fs.Bool("version", false, "print version and exit")
		agent       = fs.Bool("agent", false, "compact JSON for agents: no marketing, with decision, id, and fingerprint")
		baseline    = fs.String("baseline", "", "hide findings whose fingerprint is in this JSON report or {\"fingerprints\":[...]}")
		customHash  = fs.String("custom-hashes", "", "file of extra SHA-256 IOCs (one hex digest per line)")
		exclude     stringList
	)
	fs.Var(&exclude, "exclude", "path globs or directory names to skip, relative to the scan root (repeatable or comma-separated)")
	fs.Usage = func() { filescanUsage(fs, stderr) }

	flagArgs, positional, err := splitArgs(fs, args)
	if err != nil {
		return cfg, false, err
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cfg, false, errHelp
		}
		return cfg, false, err
	}
	if *versionFlag {
		return cfg, true, nil
	}

	cfg.root = "."
	switch len(positional) {
	case 0:
	case 1:
		cfg.root = positional[0]
	default:
		return cfg, false, errors.New("too many path arguments (want at most one)")
	}

	if cfg.format, err = report.ParseFormat(strings.ToLower(*format)); err != nil {
		return cfg, false, err
	}
	if cfg.color, err = report.ParseColorMode(*colorMode); err != nil {
		return cfg, false, err
	}
	switch strings.ToLower(*failOn) {
	case "any":
		cfg.failAny = true
	case "none":
	default:
		return cfg, false, fmt.Errorf("invalid --fail-on %q (want any|none)", *failOn)
	}
	if cfg.minSeverity, err = scan.ParseSeverity(strings.ToLower(*minSeverity)); err != nil {
		return cfg, false, fmt.Errorf("invalid --min-severity %q (want low|medium|high|critical)", *minSeverity)
	}
	if cfg.exclude, err = match.Compile(exclude...); err != nil {
		return cfg, false, fmt.Errorf("--exclude: %w", err)
	}
	if path := strings.TrimSpace(*customHash); path != "" {
		hashes, err := filescan.LoadCustomHashes(path)
		if err != nil {
			return cfg, false, fmt.Errorf("--custom-hashes: %w", err)
		}
		cfg.customHashes = hashes
	}
	cfg.strict = *strict
	cfg.quiet = *quiet || *quietLong
	cfg.verbose = *verbose || *verboseLong
	cfg.noMarketing = *noMarketing || envTruthy("OMNI_AUDIT_NO_MARKETING")
	cfg.forceMarket = *forceMarket
	cfg.baseline = strings.TrimSpace(*baseline)
	if err := applyAgent(fs, &cfg, *agent); err != nil {
		return cfg, false, err
	}
	return cfg, false, nil
}

func filescanUsage(fs *flag.FlagSet, w io.Writer) {
	fmt.Fprint(w, `Usage:
  omni-audit filescan [path] [flags]

Scan a directory tree offline for known malware hashes and signatures,
high-signal injection patterns (PHP/JS/Python/Shell/CI), disguised binaries,
Trojan Source Unicode, and high-entropy payloads next to dangerous sinks.
Nothing is executed and no network requests are made.

Flags:
`)
	fs.PrintDefaults()
	fmt.Fprint(w, `
Exit codes:
  0  no findings (or --fail-on none)
  1  findings reported
  2  usage or runtime error, or an incomplete scan with --strict
`)
}
