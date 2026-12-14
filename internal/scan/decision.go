package scan

import "unicode"

// Decisions an agent can take from a check or an --agent report.
const (
	// DecisionAllow means every checked name is claimed and not a typosquat.
	DecisionAllow = "allow"
	// DecisionBlock means at least one finding is at or above the severity gate.
	DecisionBlock = "block"
	// DecisionUnknown means a lookup failed and nothing was blocked. Callers
	// must not treat that as a safe name.
	DecisionUnknown = "unknown"
)

// Action types.
const (
	ActionRename = "rename"
)

// Confidence values for an action an agent might apply on its own.
const (
	ConfidenceHigh = "high"
)

// Action is a machine-readable fix. A rename is emitted only for a name that
// does not exist on the public registry (an unclaimed finding in the same
// result), with a single typosquat suggestion at edit distance 1 and at least
// MinRenameLength letters and digits. See RenameActions.
type Action struct {
	Type        string `json:"type"`
	Ecosystem   string `json:"ecosystem"`
	Package     string `json:"package"`
	Replacement string `json:"replacement"`
	Confidence  string `json:"confidence"`
}

// Decide maps a result to allow, block, or unknown. minSeverity is the same
// gate as --min-severity; empty means low (any finding blocks). Findings below
// the gate do not block. Any warning (a failed registry lookup, an unreadable
// manifest) yields unknown when nothing blocks.
func Decide(res *Result, minSeverity string) string {
	if res == nil {
		return DecisionUnknown
	}
	if HasSeverity(res, minSeverity) {
		return DecisionBlock
	}
	if !res.Complete() {
		return DecisionUnknown
	}
	return DecisionAllow
}

// HasSeverity reports whether res contains a finding at or above minSeverity.
// An empty severity on a finding is treated as high. An empty minSeverity
// means low.
func HasSeverity(res *Result, minSeverity string) bool {
	if res == nil || len(res.Findings) == 0 {
		return false
	}
	if minSeverity == "" {
		minSeverity = SeverityLow
	}
	threshold := SeverityRank(minSeverity)
	for _, f := range res.Findings {
		sev := f.Severity
		if sev == "" {
			sev = SeverityHigh
		}
		if SeverityRank(sev) >= threshold {
			return true
		}
	}
	return false
}

// MinRenameLength is the shortest name, counting letters and digits only, that
// gets a rename action. It is defense in depth behind the unclaimed rule: a
// short name one edit from a popular one is often ambiguous.
const MinRenameLength = 6

// RenameActions returns one rename per unambiguous typo: a typosquat finding
// with a single suggestion at distance 1, for a name the registry does not
// have (an unclaimed finding for the same ecosystem and package).
//
// A name that exists is never renamed. It may be a real package one edit from
// a popular one (authx and authy on PyPI, anbutils and adbutils), or a
// published typosquat (crossenv); either way a person picks the package. When
// the registry was not asked or did not answer, nothing is renamed. Distance
// 2, several equally close suggestions, and short names are left to a person
// too.
func RenameActions(findings []Finding) []Action {
	unclaimed := map[string]struct{}{}
	for _, f := range findings {
		if f.Reason == ReasonUnclaimed {
			unclaimed[f.Ecosystem+"\x00"+f.Package] = struct{}{}
		}
	}
	seen := map[string]struct{}{}
	var out []Action
	for _, f := range findings {
		if f.Reason != ReasonTyposquat || f.Distance != 1 || len(f.Suggestions) != 1 {
			continue
		}
		if _, ok := unclaimed[f.Ecosystem+"\x00"+f.Package]; !ok {
			continue
		}
		replacement := f.Suggestions[0]
		if replacement == "" || replacement == f.Package || alnumLen(f.Package) < MinRenameLength {
			continue
		}
		key := f.Ecosystem + "\x00" + f.Package + "\x00" + replacement
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, Action{
			Type:        ActionRename,
			Ecosystem:   f.Ecosystem,
			Package:     f.Package,
			Replacement: replacement,
			Confidence:  ConfidenceHigh,
		})
	}
	return out
}

func alnumLen(s string) int {
	n := 0
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			n++
		}
	}
	return n
}
