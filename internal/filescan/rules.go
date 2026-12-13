package filescan

import (
	"bytes"
	"path"
	"strings"
)

// Rule is a declarative signature: every Need substring must appear (case
// sensitive unless Fold is set), and the file extension must be in Exts when
// Exts is non-empty.
type Rule struct {
	ID       string
	Kind     string // usually KindSignature
	Severity string
	Exts     []string // lower-case with dot; empty = any text-like file
	Need     []string // all must appear
	Fold     bool     // case-insensitive Need match
	Message  string   // optional override
}

// DefaultRules returns the embedded webshell / miner signature catalog.
func DefaultRules() []Rule {
	return []Rule{
		{
			ID:       "php.c99.marker",
			Kind:     KindSignature,
			Severity: SeverityCritical,
			Exts:     []string{".php", ".phtml"},
			Need:     []string{"c99shell", "Safe-mode"},
			Fold:     true,
			Message:  "file matches the c99shell webshell signature",
		},
		{
			ID:       "php.r57.marker",
			Kind:     KindSignature,
			Severity: SeverityCritical,
			Exts:     []string{".php", ".phtml"},
			Need:     []string{"r57shell", "Safe mode"},
			Fold:     true,
			Message:  "file matches the r57shell webshell signature",
		},
		{
			ID:       "php.b374k.marker",
			Kind:     KindSignature,
			Severity: SeverityCritical,
			Exts:     []string{".php", ".phtml"},
			Need:     []string{"b374k", "passwd"},
			Fold:     true,
			Message:  "file matches the b374k webshell signature",
		},
		{
			ID:       "js.coinminer.stratum",
			Kind:     KindSignature,
			Severity: SeverityHigh,
			Exts:     []string{".js", ".mjs", ".cjs"},
			Need:     []string{"stratum+tcp://", "CryptoNight"},
			Fold:     true,
			Message:  "file matches a cryptominer stratum signature",
		},
		{
			ID:       "js.coinminer.coinhive",
			Kind:     KindSignature,
			Severity: SeverityHigh,
			Exts:     []string{".js", ".mjs", ".cjs", ".html", ".htm"},
			Need:     []string{"CoinHive.Anonymous", "coinhive.com"},
			Fold:     true,
			Message:  "file matches a CoinHive miner signature",
		},
		{
			ID:       "php.filesman.marker",
			Kind:     KindSignature,
			Severity: SeverityCritical,
			Exts:     []string{".php", ".phtml"},
			Need:     []string{"FilesMan", "action=upload"},
			Fold:     true,
			Message:  "file matches the FilesMan webshell signature",
		},
	}
}

func matchSignatures(rel string, data []byte, rules []Rule) []Hit {
	ext := strings.ToLower(path.Ext(rel))
	var hits []Hit
	for _, r := range rules {
		if len(r.Exts) > 0 && !extIn(ext, r.Exts) {
			continue
		}
		if !allNeed(data, r.Need, r.Fold) {
			continue
		}
		msg := r.Message
		if msg == "" {
			msg = Message(r.Kind)
		}
		sev := r.Severity
		if sev == "" {
			sev = SeverityCritical
		}
		kind := r.Kind
		if kind == "" {
			kind = KindSignature
		}
		hits = append(hits, Hit{
			Kind:     kind,
			Severity: sev,
			Line:     1,
			Message:  msg,
			RuleID:   r.ID,
		})
	}
	return hits
}

func extIn(ext string, exts []string) bool {
	for _, e := range exts {
		if ext == e {
			return true
		}
	}
	return false
}

func allNeed(data []byte, need []string, fold bool) bool {
	if len(need) == 0 {
		return false
	}
	hay := data
	if fold {
		hay = bytes.ToLower(data)
	}
	for _, n := range need {
		needle := []byte(n)
		if fold {
			needle = bytes.ToLower(needle)
		}
		if !bytes.Contains(hay, needle) {
			return false
		}
	}
	return true
}
