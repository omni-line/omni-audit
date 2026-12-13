package scan

import (
	"path"
	"path/filepath"
	"time"

	"github.com/omni-line/omni-audit/internal/filescan"
)

const WarnFilesystem = "filesystem"

// auditFilesystem runs the offline local malware / injection scanner when
// opts.Filesystem is set. Walk failures become warnings so the main supply-
// chain scan can continue; use FilesystemScan for a hard error on a bad root.
func auditFilesystem(root string, opts Options, res *Result) {
	if !opts.Filesystem {
		return
	}
	out, err := filescan.Scan(root, filescan.Options{
		Exclude:      opts.Exclude,
		CustomHashes: opts.CustomHashes,
	})
	if err != nil {
		res.Warnings = append(res.Warnings, Warning{Kind: WarnFilesystem, Message: err.Error()})
		return
	}
	appendFilesystemResult(res, out)
}

func appendFilesystemResult(res *Result, out filescan.Result) {
	res.Stats.ScannedFiles = out.Files
	for _, p := range out.Problems {
		res.Warnings = append(res.Warnings, Warning{
			Kind:     WarnFilesystem,
			Manifest: p.Path,
			Message:  p.Err.Error(),
		})
	}
	for _, fh := range out.Hits {
		pkg := path.Base(fh.Rel)
		manifest := fh.Path
		if abs, err := filepath.Abs(fh.Path); err == nil {
			manifest = abs
		}
		for _, h := range fh.Hits {
			res.Findings = append(res.Findings, Finding{
				Ecosystem:   filescan.EcosystemFor(fh.Rel, h.Kind),
				Package:     pkg,
				Manifest:    manifest,
				Line:        h.Line,
				Group:       h.RuleID,
				Reason:      ReasonFilesystem,
				Severity:    h.Severity,
				Kind:        h.Kind,
				Message:     h.Message,
				Remediation: filescan.Remediation(h.Kind),
				IDs:         ruleIDs(h.RuleID),
			})
		}
	}
}

func ruleIDs(id string) []string {
	if id == "" {
		return nil
	}
	return []string{id}
}

// FilesystemScan runs only the filesystem check and returns a Result suitable
// for the shared reporters. Used by `omni-audit filescan`. A missing or
// unreadable root is returned as an error (exit 2), matching discover.Walk.
func FilesystemScan(root string, opts Options) (*Result, error) {
	start := time.Now()
	out, err := filescan.Scan(root, filescan.Options{
		Exclude:      opts.Exclude,
		CustomHashes: opts.CustomHashes,
	})
	if err != nil {
		return nil, err
	}
	res := &Result{Findings: []Finding{}, Checks: []string{ReasonFilesystem}}
	appendFilesystemResult(res, out)
	finish(res, start)
	return res, nil
}

// IntegrityScan maps baseline diffs into a Result for the shared reporters.
func IntegrityScan(diffs []IntegrityDiff) *Result {
	start := time.Now()
	res := &Result{Findings: []Finding{}, Checks: []string{ReasonIntegrity}}
	for _, d := range diffs {
		sev := SeverityHigh
		if d.Kind == "added" {
			sev = SeverityCritical
		}
		msg := "file was " + d.Kind + " relative to the integrity baseline"
		res.Findings = append(res.Findings, Finding{
			Ecosystem:   "integrity",
			Package:     path.Base(d.Path),
			Manifest:    d.Path,
			Line:        1,
			Reason:      ReasonIntegrity,
			Severity:    sev,
			Kind:        d.Kind,
			Message:     msg,
			Remediation: "Investigate the drift, restore from a trusted release if unexpected, and regenerate the baseline only after review.",
			URL:         d.Actual,
			ResolvedURL: d.Expected,
		})
	}
	finish(res, start)
	return res
}

// IntegrityDiff is the scan-layer view of an integrity.Diff (avoids importing
// integrity into every reporter).
type IntegrityDiff struct {
	Kind     string
	Path     string
	Expected string
	Actual   string
}
