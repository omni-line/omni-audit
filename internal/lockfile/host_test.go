package lockfile_test

import (
	"strings"
	"testing"

	"github.com/omni-line/omni-audit/internal/lockfile"
)

// Only ASCII letters are lowercased: any other character is mapped by the
// client (IDNA) to a host Host cannot name offline.
func TestHostLowercasesASCIIOnly(t *testing.T) {
	for in, want := range map[string]string{
		"https://REGISTRY.Example/x.tgz":       "registry.example",
		"https://REGİSTRY.example/x.tgz":       "regİstry.example",
		"https://registry.eKample/x.tgz":       "registry.eKample",
		"https://xn--rgstry-n5a.example/x.tgz": "xn--rgstry-n5a.example",
	} {
		if got, ok := lockfile.Host(in); !ok || got != want {
			t.Errorf("Host(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func TestViolationNonASCIIHost(t *testing.T) {
	expected := []string{"registry.example"}
	for _, raw := range []string{
		"https://regİstry.example/x.tgz",  // İ, which strings.ToLower folds to i
		"https://registry.eKample/x.tgz",  // Kelvin sign, folded to k
		"https://ev%C4%B0l.example/x.tgz", // İ, percent-encoded
	} {
		for name, hosts := range map[string][]string{"expected host": expected, "public hosts": nil} {
			if _, public, bad := lockfile.Violation(raw, hosts); !bad || public {
				t.Errorf("%s: Violation(%q) = public %v, bad %v; want flagged", name, raw, public, bad)
			}
		}
	}
	// Case and the xn-- form still match.
	for raw, hosts := range map[string][]string{
		"https://REGISTRY.EXAMPLE/x.tgz":       expected,
		"https://xn--rgstry-n5a.example/x.tgz": {"XN--RGSTRY-N5A.example"},
	} {
		if _, _, bad := lockfile.Violation(raw, hosts); bad {
			t.Errorf("Violation(%q, %v) flagged", raw, hosts)
		}
	}
}

// Clients read URLs as browsers do: a host Go cannot parse is still one
// they download from, so it is flagged rather than skipped.
func TestViolationUnreadableWebURL(t *testing.T) {
	for _, raw := range []string{
		"https://ev%69l.example/x.tgz",
		"https:evil.example/x.tgz",
		"https:///evil.example/x.tgz",
		"HTTPS:\\\\evil.example\\x.tgz",
		"https://evil.example\\@registry.example/x.tgz",
		"ht\ttps://ev il.example/x.tgz",
		"\x01https://ev%zz.example/x.tgz",
	} {
		for name, hosts := range map[string][]string{"expected host": {"registry.example"}, "public hosts": nil} {
			if _, _, bad := lockfile.Violation(raw, hosts); !bad {
				t.Errorf("%s: Violation(%q) not flagged", name, raw)
			}
		}
	}
	// Values that are not web URLs stay out of the source audit.
	for _, raw := range []string{"", "file:../local", "foo/-/foo-1.0.0.tgz", "git+ssh://git@github.com/a/b.git", "ftp:%zz", "not a url"} {
		if _, _, bad := lockfile.Violation(raw, []string{"registry.example"}); bad {
			t.Errorf("Violation(%q) flagged", raw)
		}
	}
}

func TestNormalizeHostsRejectsNonASCII(t *testing.T) {
	got, err := lockfile.NormalizeHosts([]string{"REGISTRY.Example", "https://XN--rgstry-n5a.example/"})
	if err != nil || strings.Join(got, ",") != "registry.example,xn--rgstry-n5a.example" {
		t.Fatalf("NormalizeHosts = %v, %v", got, err)
	}
	if _, err := lockfile.NormalizeHosts([]string{"regİstry.example"}); err == nil {
		t.Fatal("want an error for a host that is not plain ASCII")
	}
}

// A value that does not parse is now reported, so its credentials must not
// reach the report.
func TestRedactURLUnparsed(t *testing.T) {
	for in, want := range map[string]string{
		"https://npm:s3cret@ev%69l.example/x.tgz":   "https://xxxxx@ev%69l.example/x.tgz",
		"https:npm:s3cret@evil.example/x.tgz":       "https:xxxxx@evil.example/x.tgz",
		"https://ev%69l.example/x.tgz?token=s3cret": "https://ev%69l.example/x.tgz?xxxxx",
		"https://ev%69l.example/x.tgz#s3cret":       "https://ev%69l.example/x.tgz#xxxxx",
		"https://ev%69l.example/x.tgz":              "https://ev%69l.example/x.tgz",
	} {
		got := lockfile.RedactURL(in)
		if got != want || strings.Contains(got, "s3cret") {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}
