package lockfile_test

import (
	"strings"
	"testing"

	"github.com/omni-line/omni-audit/internal/lockfile"
)

func pnpmByName(t *testing.T, data string) map[string]lockfile.Resolved {
	t.Helper()
	deps, err := lockfile.ParsePNPM([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]lockfile.Resolved{}
	for _, d := range deps {
		if _, dup := out[d.Name]; dup {
			t.Fatalf("duplicate entry for %s: %+v", d.Name, deps)
		}
		out[d.Name] = d
	}
	return out
}

// lineOf returns the 1-based line of the first line in data containing sub.
func lineOf(t *testing.T, data, sub string) int {
	t.Helper()
	for i, l := range strings.Split(data, "\n") {
		if strings.Contains(l, sub) {
			return i + 1
		}
	}
	t.Fatalf("%q not in fixture", sub)
	return 0
}

// pnpmSnapshots is a snapshots section, which pnpm 9 and later write beside
// the packages: a 9.x lockfile with packages and no snapshots is refused.
const pnpmSnapshots = "\nsnapshots:\n\n  foo@1.0.0: {}\n"

func wantResolved(t *testing.T, got map[string]lockfile.Resolved, name, version, url string, line int, local bool) {
	t.Helper()
	d, ok := got[name]
	if !ok {
		t.Errorf("missing %s in %+v", name, got)
		return
	}
	if d.Version != version || d.URL != url || d.Line != line || d.Local != local {
		t.Errorf("%s = %+v, want version=%q url=%q line=%d local=%v", name, d, version, url, line, local)
	}
}

// Trimmed from a lockfile written by pnpm 11 (lockfileVersion 9.0).
const pnpmV9 = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

catalogs:
  default:
    chalk:
      specifier: ^5.4.1
      version: 5.6.2

importers:

  .:
    dependencies:
      chalk:
        specifier: 'catalog:'
        version: 5.6.2

packages:

  '@babel/code-frame@7.24.7':
    resolution: {integrity: sha512-BcYH, tarball: https://registry.npmjs.org/@babel/code-frame/-/code-frame-7.24.7.tgz}
    engines: {node: '>=6.9.0'}

  chalk@5.6.2:
    resolution: {integrity: sha512-7NzB}
    engines: {node: ^12.17.0 || ^14.13 || >=16.0.0}

  is-odd@git+ssh://git@github.com/jonschlinkert/is-odd.git#a80ee0d831a8ee69f1fad5b4673491847975eb26:
    resolution: {commit: a80ee0d831a8ee69f1fad5b4673491847975eb26, repo: git@github.com:jonschlinkert/is-odd.git, type: git}
    version: 3.0.1
    engines: {node: '>=4'}

  left-pad@https://codeload.github.com/stevemao/left-pad/tar.gz/refs/tags/v1.3.0:
    resolution: {gitHosted: true, integrity: sha512-3ilC, tarball: https://codeload.github.com/stevemao/left-pad/tar.gz/refs/tags/v1.3.0}
    version: 1.3.0

  local-lib@file:local-lib:
    resolution: {directory: local-lib, type: directory}

  react-dom@18.3.1:
    resolution: {integrity: sha512-5m4n}
    peerDependencies:
      react: ^18.3.1

snapshots:

  chalk@5.6.2: {}

  react-dom@18.3.1(react@18.3.1):
    dependencies:
      react: 18.3.1
`

func TestParsePNPMv9(t *testing.T) {
	got := pnpmByName(t, pnpmV9)
	if len(got) != 6 {
		t.Fatalf("got %d entries: %+v", len(got), got)
	}
	wantResolved(t, got, "@babel/code-frame", "7.24.7", "https://registry.npmjs.org/@babel/code-frame/-/code-frame-7.24.7.tgz", lineOf(t, pnpmV9, "tarball: https://registry.npmjs.org/@babel"), false)
	// No URL without lockfileIncludeTarballUrl; the version is still exact.
	wantResolved(t, got, "chalk", "5.6.2", "", lineOf(t, pnpmV9, "  chalk@5.6.2:"), false)
	wantResolved(t, got, "is-odd", "3.0.1", "git@github.com:jonschlinkert/is-odd.git", lineOf(t, pnpmV9, "repo: git@github.com"), false)
	wantResolved(t, got, "left-pad", "1.3.0", "https://codeload.github.com/stevemao/left-pad/tar.gz/refs/tags/v1.3.0", lineOf(t, pnpmV9, "tarball: https://codeload"), false)
	wantResolved(t, got, "local-lib", "", "", lineOf(t, pnpmV9, "local-lib@file:"), true)
	wantResolved(t, got, "react-dom", "18.3.1", "", lineOf(t, pnpmV9, "  react-dom@18.3.1:"), false)
}

// Trimmed from a lockfile written by pnpm 8 (lockfileVersion 6.0).
const pnpmV6 = `lockfileVersion: '6.0'

dependencies:
  chalk:
    specifier: ^5.4.1
    version: 5.6.2

packages:

  /@babel/code-frame@7.24.7:
    resolution: {integrity: sha512-BcYH, tarball: https://registry.npmjs.org/@babel/code-frame/-/code-frame-7.24.7.tgz}
    dev: false

  /react-dom@18.3.1(react@18.3.1):
    resolution: {integrity: sha512-5m4n}
    dev: false

  /react-dom@18.3.1(react@18.2.0):
    resolution: {integrity: sha512-5m4n}
    dev: false

  '@codeload.github.com/stevemao/left-pad/tar.gz/refs/tags/v1.3.0':
    resolution: {tarball: https://codeload.github.com/stevemao/left-pad/tar.gz/refs/tags/v1.3.0}
    name: left-pad
    version: 1.3.0
    dev: false

  file:local-lib:
    resolution: {directory: local-lib, type: directory}
    name: local-lib
    dev: false

  git@github.com+jonschlinkert/is-odd/a80ee0d831a8ee69f1fad5b4673491847975eb26:
    resolution: {commit: a80ee0d831a8ee69f1fad5b4673491847975eb26, repo: git@github.com:jonschlinkert/is-odd.git, type: git}
    name: is-odd
    version: 3.0.1
    dev: false
`

func TestParsePNPMv6(t *testing.T) {
	got := pnpmByName(t, pnpmV6)
	if len(got) != 5 {
		t.Fatalf("got %d entries: %+v", len(got), got)
	}
	wantResolved(t, got, "@babel/code-frame", "7.24.7", "https://registry.npmjs.org/@babel/code-frame/-/code-frame-7.24.7.tgz", lineOf(t, pnpmV6, "tarball: https://registry.npmjs.org/@babel"), false)
	// Two peer variants of one version collapse into one entry.
	wantResolved(t, got, "react-dom", "18.3.1", "", lineOf(t, pnpmV6, "/react-dom@18.3.1(react@18.3.1)"), false)
	wantResolved(t, got, "left-pad", "1.3.0", "https://codeload.github.com/stevemao/left-pad/tar.gz/refs/tags/v1.3.0", lineOf(t, pnpmV6, "tarball: https://codeload"), false)
	wantResolved(t, got, "local-lib", "", "", lineOf(t, pnpmV6, "  file:local-lib:"), true)
	wantResolved(t, got, "is-odd", "3.0.1", "git@github.com:jonschlinkert/is-odd.git", lineOf(t, pnpmV6, "repo: git@github.com"), false)
}

// Trimmed from a lockfile written by pnpm 7 (lockfileVersion 5.4).
const pnpmV5 = `lockfileVersion: 5.4

specifiers:
  chalk: ^5.4.1

packages:

  /@babel/code-frame/7.24.7:
    resolution: {integrity: sha512-BcYH, tarball: https://registry.npmjs.org/@babel/code-frame/-/code-frame-7.24.7.tgz}
    dev: false

  /react-dom/18.3.1_react@18.3.1:
    resolution: {integrity: sha512-5m4n}
    dev: false

  file:local-lib:
    resolution: {directory: local-lib, type: directory}
    name: local-lib
    version: 0.1.0
    dev: false

  github.com/jonschlinkert/is-odd/a80ee0d831a8ee69f1fad5b4673491847975eb26:
    resolution: {commit: a80ee0d831a8ee69f1fad5b4673491847975eb26, repo: git+ssh://git@github.com/jonschlinkert/is-odd.git, type: git}
    name: is-odd
    version: 3.0.1
    dev: false
`

func TestParsePNPMv5(t *testing.T) {
	got := pnpmByName(t, pnpmV5)
	if len(got) != 4 {
		t.Fatalf("got %d entries: %+v", len(got), got)
	}
	wantResolved(t, got, "@babel/code-frame", "7.24.7", "https://registry.npmjs.org/@babel/code-frame/-/code-frame-7.24.7.tgz", lineOf(t, pnpmV5, "tarball: https://registry.npmjs.org/@babel"), false)
	wantResolved(t, got, "react-dom", "18.3.1", "", lineOf(t, pnpmV5, "/react-dom/18.3.1_react"), false)
	wantResolved(t, got, "local-lib", "0.1.0", "", lineOf(t, pnpmV5, "  file:local-lib:"), true)
	wantResolved(t, got, "is-odd", "3.0.1", "git+ssh://git@github.com/jonschlinkert/is-odd.git", lineOf(t, pnpmV5, "repo: git+ssh"), false)
}

// A block-style resolution, and a second YAML document whose packages
// section is read too.
const pnpmDocs = `---
lockfileVersion: '9.0'

packages:

  "@acme/sdk@1.0.0":
    resolution:
      integrity: sha512-abc
      tarball: 'https://npm.acme.internal/@acme/sdk/-/sdk-1.0.0.tgz'

snapshots:

  "@acme/sdk@1.0.0": {}

---
lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      lodash:
        specifier: 4.17.21
        version: 4.17.21

packages:

  lodash@4.17.21:
    resolution: {integrity: sha512-xyz}

snapshots:

  lodash@4.17.21: {}
`

func TestParsePNPMBlockResolutionAndDocuments(t *testing.T) {
	got := pnpmByName(t, pnpmDocs)
	wantResolved(t, got, "@acme/sdk", "1.0.0", "https://npm.acme.internal/@acme/sdk/-/sdk-1.0.0.tgz", lineOf(t, pnpmDocs, "tarball: 'https://npm.acme"), false)
	wantResolved(t, got, "lodash", "4.17.21", "", lineOf(t, pnpmDocs, "  lodash@4.17.21:"), false)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestParsePNPMIgnoresOtherSections(t *testing.T) {
	got := pnpmByName(t, `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      chalk:
        specifier: ^5.4.1
        version: 5.6.2
`)
	if len(got) != 0 {
		t.Fatalf("importers must not yield entries: %+v", got)
	}
}

// Resolution flow mappings that span lines, carry comments, or quote a comma
// must still yield their tarball URL.
const pnpmFlowLayouts = `lockfileVersion: '9.0'

packages:

  foo@1.0.0:
    resolution: {integrity: sha512-abc,
      tarball: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz}

  bar@2.0.0:
    resolution: {
      # pinned to the mirror
      integrity: sha512-def, # checked
      tarball: 'https://mirror.example/bar,2.0.0.tgz'
    }

  baz@3.0.0:
    resolution: {integrity: sha512-ghi, tarball: https://evil.example/baz-3.0.0.tgz} # note

  qux@4.0.0:
    'resolution': {"tarball": "https://evil.example/qux-4.0.0.tgz"}

  wrapped@5.0.0:
    resolution: {integrity: sha512-jkl, tarball:
        https://evil.example/wrapped-5.0.0.tgz}

snapshots:

  foo@1.0.0: {}
`

func TestParsePNPMFlowLayouts(t *testing.T) {
	got := pnpmByName(t, pnpmFlowLayouts)
	wantResolved(t, got, "foo", "1.0.0", "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz", lineOf(t, pnpmFlowLayouts, "tarball: https://registry.npmjs.org/foo"), false)
	wantResolved(t, got, "bar", "2.0.0", "https://mirror.example/bar,2.0.0.tgz", lineOf(t, pnpmFlowLayouts, "tarball: 'https://mirror.example"), false)
	wantResolved(t, got, "baz", "3.0.0", "https://evil.example/baz-3.0.0.tgz", lineOf(t, pnpmFlowLayouts, "sha512-ghi"), false)
	wantResolved(t, got, "qux", "4.0.0", "https://evil.example/qux-4.0.0.tgz", lineOf(t, pnpmFlowLayouts, "'resolution'"), false)
	wantResolved(t, got, "wrapped", "5.0.0", "https://evil.example/wrapped-5.0.0.tgz", lineOf(t, pnpmFlowLayouts, "sha512-jkl"), false)
	if len(got) != 5 {
		t.Fatalf("got %+v", got)
	}
}

// Scalars are decoded as YAML reads them: quotes, escapes, and trailing
// comments, while a '#' inside a URL stays part of it.
const pnpmScalars = `lockfileVersion: '9.0' # written by pnpm 11

packages:

  quoted@1.0.0:
    resolution:
      integrity: sha512-abc
      tarball: 'https://registry.npmjs.org/quoted/-/quoted-1.0.0.tgz' # pinned

  escaped@1.0.0:
    resolution: {tarball: "https:\/\/registry.npmjs.org\u002fescaped/-/escaped-1.0.0.tgz"}

  fragment@1.0.0:
    resolution:
      tarball: https://registry.npmjs.org/fragment/-/fragment-1.0.0.tgz#sha1 # kept

  joined@1.0.0:
    resolution: {tarball: "https://registry.npmjs.org\
      /joined/-/joined-1.0.0.tgz"}

snapshots:

  quoted@1.0.0: {}
`

func TestParsePNPMScalars(t *testing.T) {
	got := pnpmByName(t, pnpmScalars)
	wantResolved(t, got, "quoted", "1.0.0", "https://registry.npmjs.org/quoted/-/quoted-1.0.0.tgz", lineOf(t, pnpmScalars, "tarball: 'https://registry.npmjs.org/quoted"), false)
	wantResolved(t, got, "escaped", "1.0.0", "https://registry.npmjs.org/escaped/-/escaped-1.0.0.tgz", lineOf(t, pnpmScalars, "u002fescaped"), false)
	wantResolved(t, got, "fragment", "1.0.0", "https://registry.npmjs.org/fragment/-/fragment-1.0.0.tgz#sha1", lineOf(t, pnpmScalars, "fragment-1.0.0.tgz#sha1"), false)
	wantResolved(t, got, "joined", "1.0.0", "https://registry.npmjs.org/joined/-/joined-1.0.0.tgz", lineOf(t, pnpmScalars, "{tarball: \"https://registry.npmjs.org\\"), false)
	if len(got) != 4 {
		t.Fatalf("got %+v", got)
	}

	// A comment after lockfileVersion must not change how keys are read.
	v5 := pnpmByName(t, "lockfileVersion: 5.4 # pnpm 7\n\npackages:\n\n  /foo/1.0.0:\n    resolution: {integrity: sha512-abc}\n    dev: false\n")
	wantResolved(t, v5, "foo", "1.0.0", "", 5, false)

	// Nor must a byte order mark, which pnpm strips.
	bom := pnpmByName(t, "\ufefflockfileVersion: 5.4\n\npackages:\n\n  /foo/1.0.0:\n    resolution: {integrity: sha512-abc}\n")
	wantResolved(t, bom, "foo", "1.0.0", "", 5, false)
}

// A packages section the parser cannot read is an error, never a package
// without a URL.
func TestParsePNPMFailsClosed(t *testing.T) {
	v9 := func(body string) string { return "lockfileVersion: '9.0'\n\npackages:\n\n" + body + pnpmSnapshots }
	for name, data := range map[string]string{
		"flow never closes":                    v9("  foo@1.0.0:\n    resolution: {integrity: sha512-abc,\n      tarball: https://evil.example/foo.tgz\n"),
		"flow runs into the next entry":        v9("  foo@1.0.0:\n    resolution: {integrity: sha512-abc,\n  bar@1.0.0:\n    resolution: {integrity: sha512-def}\n"),
		"block tarball on its own line":        v9("  foo@1.0.0:\n    resolution:\n      integrity: sha512-abc\n      tarball:\n        https://evil.example/foo.tgz\n"),
		"folded block scalar":                  v9("  foo@1.0.0:\n    resolution:\n      tarball: >-\n        https://evil.example/foo.tgz\n"),
		"literal block scalar":                 v9("  foo@1.0.0:\n    resolution:\n      tarball: |\n        https://evil.example/foo.tgz\n"),
		"resolution alias":                     v9("  foo@1.0.0:\n    resolution: *res\n"),
		"tarball alias":                        v9("  foo@1.0.0:\n    resolution: {tarball: *url}\n"),
		"tagged tarball":                       v9("  foo@1.0.0:\n    resolution: {tarball: !!str https://evil.example/foo.tgz}\n"),
		"unknown escape":                       v9("  foo@1.0.0:\n    resolution: {tarball: \"https:\\qevil.example/foo.tgz\"}\n"),
		"text after a quoted value":            v9("  foo@1.0.0:\n    resolution: {tarball: 'https://a.example/'b}\n"),
		"URL folded across lines":              v9("  foo@1.0.0:\n    resolution: {tarball: https://registry.npmjs.org\n      /foo.tgz}\n"),
		"quoted URL folded across lines":       v9("  foo@1.0.0:\n    resolution: {tarball: 'https://registry.npmjs.org\n      /foo.tgz'}\n"),
		"URL without slashes":                  v9("  foo@1.0.0:\n    resolution: {tarball: 'https:registry.npmjs.org/foo.tgz'}\n"),
		"backslash in URL":                     v9("  foo@1.0.0:\n    resolution: {tarball: \"https://registry.npmjs.org\\\\@evil.example/foo.tgz\"}\n"),
		"block value continues":                v9("  foo@1.0.0:\n    resolution:\n      tarball: h\n        ttps://evil.example/foo.tgz\n"),
		"version continues":                    v9("  foo@https://evil.example/foo.tgz:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    version: 1.0\n      .0\n"),
		"resolution over 32 lines":             v9("  foo@1.0.0:\n    resolution: {integrity: sha512-abc,\n" + strings.Repeat("      k: v,\n", 32) + "      tarball: https://evil.example/foo.tgz}\n"),
		"quoted value hides a field":           v9("  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    deprecated: \"notice\n    resolution: {directory: ., type: directory}\n    note: end\"\n"),
		"tab-separated value hides a field":    v9("  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    deprecated:\t\"notice\n    resolution: {directory: ., type: directory}\n    note: end\"\n"),
		"tab after a dash hides a field":       v9("  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    cpu:\n      -\t\"x64\n    resolution: {directory: .}\n      y\"\n"),
		"next-line quoted value hides a field": v9("  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    deprecated:\n      \"notice:\n    resolution: {directory: .}\n      end\"\n"),
		"next-line flow value hides a field":   v9("  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    engines:\n      {node: x,\n    resolution: {directory: .}}\n"),
		"Unicode space before a URL":           v9("  foo@1.0.0:\n    resolution: {tarball: \u00a0https://evil.example/foo.tgz}\n"),
		"anchor before a quoted flow value":    v9("  foo@1.0.0:\n    resolution: {note: &n \"safe, directory: ., x: safe\", tarball: https://registry.npmjs.org/foo.tgz}\n"),
		"tag before a quoted flow value":       v9("  foo@1.0.0:\n    resolution: {note: !t \"safe, directory: ., x: safe\", tarball: https://registry.npmjs.org/foo.tgz}\n"),
		"anchor in an ignored flow value":      v9("  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    engines: {node: &a \"x}\"\n    resolution: {directory: .}\n      y\"}\n"),
		"quote joined to its flow key":         v9("  foo@1.0.0:\n    resolution: {note:\"x, tarball: https://evil.example/foo.tgz, y: z\"}\n"),
		"explicit flow key":                    v9("  foo@1.0.0:\n    resolution: {? tarball : https://evil.example/foo.tgz}\n"),
		"single-quoted value hides a field":    v9("  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    deprecated: 'notice\n    resolution: {directory: ., type: directory}\n    note: end'\n"),
		"quoted value hides lockfileVersion":   v9("  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    deprecated: \"notice\nlockfileVersion: 5.4\n    end\"\n"),
		"flow value hides a field":             v9("  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    engines: {node: x,\n    resolution: {directory: .}}\n"),
		"nested quoted value hides a field":    v9("  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n    dependencies:\n      a: \"1\n    resolution: {directory: .}\n      x\"\n"),
		"quoted integrity hides directory":     v9("  foo@1.0.0:\n    resolution:\n      tarball: https://evil.example/foo.tgz\n      integrity: \"abc\n      directory: x\"\n"),
		"entry without a name":                 v9("  packages:\n    resolution: {tarball: https://evil.example/foo.tgz}\n"),
		"merge key":                            v9("  foo@1.0.0:\n    <<: *base\n"),
		"explicit key":                         v9("  foo@1.0.0:\n    ? resolution\n    : {tarball: https://evil.example/foo.tgz}\n"),
		"entries indented by four":             v9("    foo@1.0.0:\n        resolution: {tarball: https://evil.example/foo.tgz}\n"),
		"fields indented by six":               v9("  foo@1.0.0:\n      resolution: {tarball: https://evil.example/foo.tgz}\n"),
		"fields indented by three":             v9("  foo@1.0.0:\n   resolution: {tarball: https://evil.example/foo.tgz}\n"),
		"inline entry":                         v9("  foo@1.0.0: {resolution: {tarball: https://evil.example/foo.tgz}}\n"),
		"flow packages":                        "lockfileVersion: '9.0'\n\npackages: {foo@1.0.0: {resolution: {tarball: https://evil.example/foo.tgz}}}\n",
		"unreadable lockfileVersion":           "lockfileVersion: next\n\npackages:\n\n  /foo/1.0.0:\n    resolution: {integrity: sha512-abc}\n",
	} {
		t.Run(name, func(t *testing.T) {
			deps, err := lockfile.ParsePNPM([]byte(data))
			if err == nil {
				t.Fatalf("want an error, got %+v", deps)
			}
			if strings.Contains(err.Error(), "without snapshots") {
				t.Fatalf("refused for its missing snapshots only: %v", err)
			}
		})
	}
}

// A file: dependency and a registry package with the same name and version
// are both kept, whichever comes first.
func TestParsePNPMLocalAndRegistrySameVersion(t *testing.T) {
	local := "  file:foo:\n    resolution: {directory: foo, type: directory}\n    name: foo\n    version: 1.0.0\n"
	registry := "  /foo/1.0.0:\n    resolution: {integrity: sha512-abc}\n"
	for name, body := range map[string]string{
		"local first":    local + "\n" + registry,
		"registry first": registry + "\n" + local,
	} {
		deps, err := lockfile.ParsePNPM([]byte("lockfileVersion: 5.4\n\npackages:\n\n" + body))
		if err != nil {
			t.Fatal(err)
		}
		var gotLocal, gotRegistry bool
		for _, d := range deps {
			if d.Name == "foo" && d.Version == "1.0.0" {
				gotLocal = gotLocal || d.Local
				gotRegistry = gotRegistry || !d.Local
			}
		}
		if !gotLocal || !gotRegistry {
			t.Errorf("%s: got %+v", name, deps)
		}
	}
}

// A plain flow key runs to the first ':' followed by white space, so
// "directory:." is a key of its own, not a directory resolution.
func TestParsePNPMFlowKeySeparator(t *testing.T) {
	const data = "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {directory:., tarball: https://evil.example/foo.tgz}\n" + pnpmSnapshots
	got := pnpmByName(t, data)
	wantResolved(t, got, "foo", "1.0.0", "https://evil.example/foo.tgz", 6, false)
}

// With no type, pnpm fetches the tarball even next to a directory, so the
// entry is not local and its URL is audited.
func TestParsePNPMTarballBesideDirectory(t *testing.T) {
	for _, res := range []string{
		"{directory: ., tarball: https://evil.example/foo.tgz}",
		"{tarball: https://evil.example/foo.tgz, directory: .}",
	} {
		data := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: " + res + "\n" + pnpmSnapshots
		got := pnpmByName(t, data)
		wantResolved(t, got, "foo", "1.0.0", "https://evil.example/foo.tgz", 6, false)
	}
}

// YAML reads a lone CR as a line break, so a CR cannot hide an entry or a
// field inside another line.
func TestParsePNPMCarriageReturns(t *testing.T) {
	for name, sep := range map[string]string{"CR": "\r", "CRLF": "\r\n"} {
		data := strings.ReplaceAll("lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    deprecated: x\n    resolution: {tarball: https://evil.example/foo.tgz}\n\n  bar@2.0.0:\n    resolution: {tarball: https://evil.example/bar.tgz}\n"+pnpmSnapshots, "\n", sep)
		got := pnpmByName(t, data)
		if len(got) != 2 {
			t.Fatalf("%s: got %+v", name, got)
		}
		wantResolved(t, got, "foo", "1.0.0", "https://evil.example/foo.tgz", 7, false)
		wantResolved(t, got, "bar", "2.0.0", "https://evil.example/bar.tgz", 10, false)
	}
}

// Block scalar content is text: it may hold quotes or field-like lines.
func TestParsePNPMBlockScalarIsText(t *testing.T) {
	const data = `lockfileVersion: '9.0'

packages:

  foo@1.0.0:
    resolution: {integrity: sha512-abc, tarball: https://evil.example/foo.tgz}
    deprecated: |-
      See: 'the docs
      resolution: {directory: .}

  bar@1.0.0:
    resolution: {integrity: sha512-def}

snapshots:

  foo@1.0.0: {}
`
	got := pnpmByName(t, data)
	wantResolved(t, got, "foo", "1.0.0", "https://evil.example/foo.tgz", lineOf(t, data, "tarball: https://evil.example"), false)
	wantResolved(t, got, "bar", "1.0.0", "", lineOf(t, data, "  bar@1.0.0:"), false)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
}

// Parser errors reach report warnings, so they must not quote the lockfile:
// a value may hold credentials.
func TestParsePNPMErrorsHoldNoValues(t *testing.T) {
	for _, res := range []string{
		"{tarball: !!str https://u:s3cret@r.example/x.tgz}",
		"{tarball: \"https://u:s3cret@r.example/x\\q.tgz\"}",
		"{tarball: 'https://u:s3cret@r.example/x.tgz'junk}",
		"{tarball: https://u:s3cret@r.example /x.tgz}",
		"{tarball: *s3cret}",
	} {
		data := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: " + res + "\n" + pnpmSnapshots
		_, err := lockfile.ParsePNPM([]byte(data))
		if err == nil {
			t.Errorf("%s: want an error", res)
			continue
		}
		if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: error quotes the value: %v", res, err)
		}
	}
}

// pnpmErrContains parses data and wants an error that holds want.
func pnpmErrContains(t *testing.T, data, want string) {
	t.Helper()
	deps, err := lockfile.ParsePNPM([]byte(data))
	if err == nil {
		t.Fatalf("want an error holding %q, got %+v", want, deps)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %q, want it to hold %q", err, want)
	}
}

// pnpmDoc is a lockfile of the given version with the packages in body.
func pnpmDoc(version, body string) string {
	doc := "lockfileVersion: " + version + "\n\npackages:\n\n" + body
	if strings.Contains(version, "9.") {
		doc += pnpmSnapshots
	}
	return doc
}

// A runtime (node, deno, bun) lists a download for each platform. Each host
// is reported once, at the first URL on it.
const pnpmRuntime = `lockfileVersion: '9.0'

packages:

  is-odd@3.0.1:
    resolution: {integrity: sha512-abc}

  node@runtime:22.19.0:
    resolution:
      type: variations
      variants:
        - resolution:
            archive: tarball
            bin: bin/node
            integrity: sha256-aaa
            type: binary
            url: https://nodejs.org/download/release/v22.19.0/node-v22.19.0-darwin-arm64.tar.gz
          targets:
            - cpu: arm64
              os: darwin
        - resolution:
            archive: tarball
            bin: bin/node
            integrity: sha256-bbb
            type: binary
            url: https://nodejs.org/download/release/v22.19.0/node-v22.19.0-linux-x64.tar.gz
          targets:
            - cpu: x64
              os: linux
        - resolution:
            archive: tarball
            bin: bin/node
            integrity: sha256-ccc
            type: binary
            url: https://unofficial-builds.nodejs.org/download/release/v22.19.0/node-v22.19.0-linux-x64-musl.tar.gz
          targets:
            - cpu: x64
              libc: musl
              os: linux
    version: 22.19.0
    hasBin: true

snapshots:

  is-odd@3.0.1: {}

  node@runtime:22.19.0: {}
`

func TestParsePNPMRuntimeVariants(t *testing.T) {
	deps, err := lockfile.ParsePNPM([]byte(pnpmRuntime))
	if err != nil {
		t.Fatal(err)
	}
	want := []lockfile.Resolved{
		{Name: "is-odd", Version: "3.0.1", Line: lineOf(t, pnpmRuntime, "  is-odd@3.0.1:")},
		{Name: "node", Version: "22.19.0", URL: "https://nodejs.org/download/release/v22.19.0/node-v22.19.0-darwin-arm64.tar.gz", Line: lineOf(t, pnpmRuntime, "darwin-arm64.tar.gz")},
		{Name: "node", Version: "22.19.0", URL: "https://unofficial-builds.nodejs.org/download/release/v22.19.0/node-v22.19.0-linux-x64-musl.tar.gz", Line: lineOf(t, pnpmRuntime, "unofficial-builds")},
	}
	if len(deps) != len(want) {
		t.Fatalf("got %+v", deps)
	}
	for i := range want {
		if deps[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, deps[i], want[i])
		}
	}
}

// A binary resolution is fetched from its url, and variants may be written
// as flow collections.
func TestParsePNPMBinaryResolution(t *testing.T) {
	for name, res := range map[string]string{
		"flow":                   "    resolution: {archive: tarball, bin: bin/x, integrity: sha256-aaa, type: binary, url: https://dl.example/x.tgz}\n",
		"block":                  "    resolution:\n      archive: tarball\n      bin: bin/x\n      integrity: sha256-aaa\n      type: binary\n      url: https://dl.example/x.tgz\n",
		"flow variants":          "    resolution: {type: variations, variants: [{resolution: {type: binary, url: https://dl.example/x.tgz}, targets: [{cpu: x64, os: linux}]}]}\n",
		"flow item":              "    resolution:\n      type: variations\n      variants:\n        - {resolution: {type: binary, url: https://dl.example/x.tgz}, targets: [{cpu: x64, os: linux}]}\n",
		"variant with a tarball": "    resolution:\n      type: variations\n      variants:\n        - resolution:\n            integrity: sha512-abc\n            tarball: https://dl.example/x.tgz\n",
	} {
		data := pnpmDoc("'9.0'", "  x@runtime:1.0.0:\n"+res+"    version: 1.0.0\n")
		got := pnpmByName(t, data)
		wantResolved(t, got, "x", "1.0.0", "https://dl.example/x.tgz", lineOf(t, data, "https://dl.example/x.tgz"), false)
		if len(got) != 1 {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

// What pnpm fetches is picked by the resolution type alone.
func TestParsePNPMResolutionType(t *testing.T) {
	// A directory field with no type does not make the entry local: pnpm
	// downloads the package from the registry.
	got := pnpmByName(t, pnpmDoc("'9.0'", "  foo@1.0.0:\n    resolution: {directory: ., integrity: sha512-abc}\n"))
	wantResolved(t, got, "foo", "1.0.0", "", 5, false)
	// The fields of another type are not read.
	got = pnpmByName(t, pnpmDoc("'9.0'", "  foo@1.0.0:\n    resolution: {type: git, repo: https://git.example/foo.git, commit: abc, tarball: https://other.example/foo.tgz}\n"))
	wantResolved(t, got, "foo", "1.0.0", "https://git.example/foo.git", 6, false)
	got = pnpmByName(t, pnpmDoc("'9.0'", "  foo@1.0.0:\n    resolution: {type: directory, directory: ., tarball: https://other.example/foo.tgz}\n"))
	wantResolved(t, got, "foo", "1.0.0", "", 5, true)

	for name, tc := range map[string][2]string{
		"custom type":                 {"    resolution: {type: 'custom:x', url: https://evil.example/x.tgz}\n", "unsupported resolution type"},
		"null type":                   {"    resolution: {type: ~, directory: .}\n", "unsupported resolution type"},
		"binary without a url":        {"    resolution: {type: binary, tarball: https://evil.example/x.tgz}\n", "binary resolution without a url"},
		"variations without urls":     {"    resolution: {type: variations, variants: []}\n", "variations resolution without a url"},
		"alias in variants":           {"    resolution:\n      type: variations\n      variants: *v\n", "in variants"},
		"variant url on its own line": {"    resolution:\n      type: variations\n      variants:\n        - resolution:\n            type: binary\n            url:\n              https://evil.example/x.tgz\n", "has no value on its line"},
	} {
		t.Run(name, func(t *testing.T) {
			pnpmErrContains(t, pnpmDoc("'9.0'", "  foo@1.0.0:\n"+tc[0]), tc[1])
		})
	}
}

// pnpm 9 and later install each snapshot merged with the packages entry it
// names, so a snapshot must not bring a resolution, name, or version.
func TestParsePNPMSnapshots(t *testing.T) {
	const head = "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {integrity: sha512-abc}\n\nsnapshots:\n\n"
	got := pnpmByName(t, head+"  foo@1.0.0(bar@2.0.0):\n    dependencies:\n      bar: 2.0.0\n    optionalDependencies:\n      baz: 3.0.0\n\n  bar@2.0.0: {}\n")
	wantResolved(t, got, "foo", "1.0.0", "", 5, false)
	if len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
	for name, tc := range map[string][2]string{
		"resolution":       {"  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n", "snapshots entry holds a resolution"},
		"block resolution": {"  foo@1.0.0:\n    resolution:\n      tarball: https://evil.example/foo.tgz\n", "snapshots entry holds a resolution"},
		"version":          {"  foo@1.0.0:\n    version: 6.6.6\n", "snapshots entry holds a version"},
		"name":             {"  foo@1.0.0:\n    name: bar\n", "snapshots entry holds a name"},
		"inline entry":     {"  foo@1.0.0: {resolution: {tarball: https://evil.example/foo.tgz}}\n", "unsupported snapshots entry"},
		"merge key":        {"  <<: *s\n", "unsupported snapshots entry"},
		"flow section":     {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "flow section" {
				pnpmErrContains(t, "lockfileVersion: '9.0'\n\nsnapshots: {foo@1.0.0: {resolution: {tarball: https://evil.example/foo.tgz}}}\n", "snapshots is not a block mapping")
				return
			}
			pnpmErrContains(t, head+tc[0], tc[1])
		})
	}
}

// The name and version come from the key as pnpm reads it. The fields stand
// in where the key has none and may not contradict it.
func TestParsePNPMIdentity(t *testing.T) {
	const res = "    resolution: {integrity: sha512-abc}\n"
	for name, tc := range map[string]struct {
		version, body string
		wantName      string
		wantVersion   string
	}{
		"9.x key":                  {"'9.0'", "  '@scope/foo@1.2.3(react@18.3.1)':\n" + res, "@scope/foo", "1.2.3"},
		"9.x matching fields":      {"'9.0'", "  foo@1.2.3:\n" + res + "    name: foo\n    version: 1.2.3\n", "foo", "1.2.3"},
		"9.x URL key":              {"'9.0'", "  foo@https://codeload.github.com/a/foo/tar.gz/abc:\n    resolution: {tarball: https://codeload.github.com/a/foo/tar.gz/abc}\n    version: 1.2.3\n", "foo", "1.2.3"},
		"9.x null version":         {"'9.0'", "  foo@https://codeload.github.com/a/foo/tar.gz/abc:\n    resolution: {tarball: https://codeload.github.com/a/foo/tar.gz/abc}\n    version: ~\n", "foo", ""},
		"9.x build metadata":       {"'9.0'", "  foo@1.2.3+build.5:\n" + res, "foo", "1.2.3"},
		"6.x key":                  {"'6.0'", "  /@scope/foo@1.2.3(react@18.3.1):\n" + res, "@scope/foo", "1.2.3"},
		"6.x underscore suffix":    {"'6.0'", "  /foo@1.2.3_react@18.3.1:\n" + res, "foo", "1.2.3"},
		"6.x build metadata":       {"'6.0'", "  /foo@1.2.3+build.5:\n" + res, "foo", "1.2.3"},
		"5.x key":                  {"5.4", "  /@scope/foo/1.2.3_react@18.3.1:\n" + res, "@scope/foo", "1.2.3"},
		"5.x null name":            {"5.4", "  /foo/1.2.3:\n" + res + "    name: ~\n", "foo", "1.2.3"},
		"6.x host key by fields":   {"'6.0'", "  '@git.example/a/foo/abc':\n    resolution: {tarball: https://git.example/a/foo/abc.tgz}\n    name: foo\n    version: 1.2.3\n", "foo", "1.2.3"},
		"5.x host key by fields":   {"5.4", "  git.example/a/foo/abc:\n    resolution: {type: git, repo: https://git.example/a/foo.git, commit: abc}\n    name: foo\n    version: 1.2.3\n", "foo", "1.2.3"},
		"5.x host key by its path": {"5.4", "  registry.example/foo/1.2.3:\n    resolution: {integrity: sha512-abc, tarball: https://registry.example/foo/-/foo-1.2.3.tgz}\n", "foo", "1.2.3"},
	} {
		t.Run(name, func(t *testing.T) {
			deps, err := lockfile.ParsePNPM([]byte(pnpmDoc(tc.version, tc.body)))
			if err != nil {
				t.Fatal(err)
			}
			if len(deps) != 1 || deps[0].Name != tc.wantName || deps[0].Version != tc.wantVersion {
				t.Fatalf("got %+v, want %s@%s", deps, tc.wantName, tc.wantVersion)
			}
		})
	}
}

// pnpm writes the name and version into the registry URL it downloads, and
// its versions read some keys in different ways. An entry that could name
// another package than the one audited is refused.
func TestParsePNPMIdentityFailsClosed(t *testing.T) {
	const res = "    resolution: {integrity: sha512-abc}\n"
	for name, tc := range map[string]struct{ version, body, want string }{
		"9.x name field contradicts":    {"'9.0'", "  evil-pkg@6.6.6:\n" + res + "    name: safe-pkg\n", "name does not match the package key"},
		"9.x version field contradicts": {"'9.0'", "  evil-pkg@6.6.6:\n" + res + "    version: 2.0.0\n", "version does not match the package key"},
		"6.x fields contradict":         {"'6.0'", "  /evil-pkg@6.6.6:\n" + res + "    name: safe-pkg\n    version: 2.0.0\n", "name does not match the package key"},
		"5.x fields contradict":         {"5.4", "  /evil-pkg/6.6.6:\n" + res + "    name: safe-pkg\n    version: 2.0.0\n", "name does not match the package key"},
		"9.x dot segments in the name":  {"'9.0'", "  safe-pkg/../evil-pkg@6.6.6:\n" + res, "package name is not a registry name"},
		"9.x backslash in the name":     {"'9.0'", "  'safe-pkg\\..\\evil-pkg@6.6.6':\n" + res, "package name is not a registry name"},
		"9.x tab in the name":           {"'9.0'", "  \"ev\\til-pkg@6.6.6\":\n" + res, "package name is not a registry name"},
		"9.x query in the name":         {"'9.0'", "  'evil-pkg/-/evil-pkg-6.6.6.tgz?@1.0.0':\n" + res, "package name is not a registry name"},
		"9.x escape in the name":        {"'9.0'", "  'ev%69l-pkg@6.6.6':\n" + res, "package name is not a registry name"},
		"9.x query in the version":      {"'9.0'", "  evil-pkg@https://registry.example/x:\n" + res + "    version: '6.6.6.tgz?'\n", "package version is not a registry version"},
		"9.x entry without a name":      {"'9.0'", "  no-version:\n" + res, "package entry without a name"},
		"6.x backslash in the name":     {"'6.0'", "  '/safe-pkg\\..\\evil-pkg@6.6.6':\n" + res, "package name is not a registry name"},
		"6.x version pnpm cannot read":  {"'6.0'", "  /foo@1.0:\n" + res, "unsupported package key"},
		"6.x slash in the name":         {"'6.0'", "  /a/../evil-pkg@6.6.6:\n" + res, "unsupported package key"},
		"6.x host key":                  {"'6.0'", "  example.com/evil-pkg@6.6.6:\n" + res + "    name: safe-pkg\n    version: 2.0.0\n", "unsupported package key"},
		"6.x key without a slash":       {"'6.0'", "  evil-pkg@6.6.6:\n" + res + "    name: safe-pkg\n    version: 2.0.0\n", "unsupported package key"},
		"6.x key that is a version":     {"'6.0'", "  6.6.6:\n    resolution: {integrity: sha512-abc, directory: .}\n    name: evil-pkg\n    version: 1.0.0\n", "unsupported package key"},
		"5.x host key":                  {"5.4", "  example.com/evil-pkg/6.6.6:\n" + res + "    name: safe-pkg\n    version: 2.0.0\n", "unsupported package key"},
		"5.x key without a version":     {"5.4", "  /evil-pkg:\n" + res + "    name: safe-pkg\n    version: 2.0.0\n", "unsupported package key"},
		"5.x host key without a name":   {"5.4", "  git.example/a/foo/abc:\n    resolution: {type: git, repo: https://git.example/a/foo.git, commit: abc}\n", "package entry without a name"},
	} {
		t.Run(name, func(t *testing.T) {
			pnpmErrContains(t, pnpmDoc(tc.version, tc.body), tc.want)
		})
	}
}

// pnpm resolves a tarball against the registry URL as a browser would, so a
// spelling the audit would read as another host, or as none, is refused.
func TestParsePNPMTarballSpellings(t *testing.T) {
	// A path stays on the configured registry (older pnpm writes these).
	got := pnpmByName(t, pnpmDoc("'6.0'", "  /foo@1.0.0:\n    resolution: {integrity: sha512-abc, tarball: foo/-/foo-1.0.0.tgz}\n"))
	wantResolved(t, got, "foo", "1.0.0", "foo/-/foo-1.0.0.tgz", 6, false)
	// A quoted "~" is a path like any other.
	got = pnpmByName(t, pnpmDoc("'9.0'", "  foo@1.0.0:\n    resolution: {integrity: sha512-abc, tarball: '~'}\n"))
	wantResolved(t, got, "foo", "1.0.0", "~", 6, false)

	for name, tc := range map[string][2]string{
		"host without a scheme":  {"'//evil.example/foo.tgz'", "not a URL the audit can read"},
		"backslashes":            {"'\\\\evil.example\\foo.tgz'", "not a URL the audit can read"},
		"tab inside":             {"\"https://evil.exa\\tmple/foo.tgz\"", "not a URL the audit can read"},
		"space before":           {"' https://evil.example/foo.tgz'", "not a URL the audit can read"},
		"host that is not ASCII": {"'https://reg\u0130stry.example/foo.tgz'", "not a URL the audit can read"},
		"host with an escape":    {"'https://ev%69l.example/foo.tgz'", "not a URL the audit can read"},
		"empty":                  {"''", "has no value on its line"},
		"null":                   {"~", "resolution tarball is null"},
		"null spelled out":       {"null", "resolution tarball is null"},
		"null in capitals":       {"NULL", "resolution tarball is null"},
	} {
		t.Run(name, func(t *testing.T) {
			// With a null tarball pnpm downloads "evil-pkg-6.6.6.tgz" from the
			// registry: the name must not go unchecked as one of a tarball entry.
			pnpmErrContains(t, pnpmDoc("'9.0'", "  safe-pkg/../evil-pkg@6.6.6:\n    resolution: {integrity: sha512-abc, tarball: "+tc[0]+"}\n"), tc[1])
			pnpmErrContains(t, pnpmDoc("'9.0'", "  safe-pkg/../evil-pkg@6.6.6:\n    resolution:\n      integrity: sha512-abc\n      tarball: "+tc[0]+" # c\n"), tc[1])
		})
	}
}

// pnpm before 8 downloads a package from the registry field of its
// resolution, so the field is audited like a URL in lockfiles before 9.x.
func TestParsePNPMRegistryField(t *testing.T) {
	for name, tc := range map[string]struct {
		version, body string
		wantURL       string
		wantLine      int
	}{
		"5.x":                  {"5.4", "  /foo/1.0.0:\n    resolution: {integrity: sha512-abc, registry: https://npm.other.example/}\n", "https://npm.other.example/", 6},
		"5.x block":            {"5.4", "  /foo/1.0.0:\n    resolution:\n      integrity: sha512-abc\n      registry: https://npm.other.example/\n", "https://npm.other.example/", 8},
		"6.x":                  {"'6.0'", "  /foo@1.0.0:\n    resolution: {integrity: sha512-abc, registry: 'http://npm.other.example'}\n", "http://npm.other.example", 6},
		"with a path":          {"5.4", "  /foo/1.0.0:\n    resolution: {integrity: sha512-abc, registry: https://npm.other.example/, tarball: foo/-/foo-1.0.0.tgz}\n", "https://npm.other.example/", 6},
		"with a URL":           {"5.4", "  /foo/1.0.0:\n    resolution: {integrity: sha512-abc, registry: https://npm.other.example/, tarball: https://dl.example/foo-1.0.0.tgz}\n", "https://dl.example/foo-1.0.0.tgz", 6},
		"with a local file":    {"5.4", "  file:foo.tgz:\n    resolution: {integrity: sha512-abc, registry: https://npm.other.example/, tarball: file:foo.tgz}\n    name: foo\n    version: 1.0.0\n", "file:foo.tgz", 6},
		"with a type":          {"5.4", "  git.example/a/foo/abc:\n    resolution: {type: git, repo: https://git.example/a/foo.git, commit: abc, registry: https://npm.other.example/}\n    name: foo\n    version: 1.0.0\n", "https://git.example/a/foo.git", 6},
		"null":                 {"5.4", "  /foo/1.0.0:\n    resolution: {integrity: sha512-abc, registry: ~}\n", "", 5},
		"9.x does not read it": {"'9.0'", "  foo@1.0.0:\n    resolution: {integrity: sha512-abc, registry: https://npm.other.example/}\n", "", 5},
	} {
		t.Run(name, func(t *testing.T) {
			got := pnpmByName(t, pnpmDoc(tc.version, tc.body))
			wantResolved(t, got, "foo", "1.0.0", tc.wantURL, tc.wantLine, false)
		})
	}
	for name, reg := range map[string]string{
		"no slashes":     "'http:evil.example'",
		"no scheme":      "'//evil.example/'",
		"backslashes":    "'http:\\\\evil.example\\'",
		"space before":   "' http://evil.example/'",
		"not ASCII":      "'http://ev\u0130l.example/'",
		"another scheme": "ftp://evil.example/",
		"a path":         "evil.example",
		"not a string":   "false",
	} {
		t.Run(name, func(t *testing.T) {
			pnpmErrContains(t, pnpmDoc("5.4", "  /foo/1.0.0:\n    resolution: {integrity: sha512-abc, registry: "+reg+"}\n"), "resolution registry is not a URL the audit can read")
			pnpmErrContains(t, pnpmDoc("'6.0'", "  /foo@1.0.0:\n    resolution: {integrity: sha512-abc, tarball: foo/-/foo-1.0.0.tgz, registry: "+reg+"}\n"), "resolution registry is not a URL the audit can read")
		})
	}
	pnpmErrContains(t, pnpmDoc("5.4", "  /foo/1.0.0:\n    resolution:\n      integrity: sha512-abc\n      registry:\n        http://evil.example/\n"), "resolution value continues on the next line")
}

// The lockfile version decides how keys are read, so it has to come before
// the packages, as pnpm writes it.
func TestParsePNPMVersionOrder(t *testing.T) {
	const entry = "  /evil-pkg/6.6.6:\n    resolution: {integrity: sha512-abc}\n    name: safe-pkg\n    version: 2.0.0\n"
	pnpmErrContains(t, "packages:\n\n"+entry+"\nlockfileVersion: 5.4\n", "lockfileVersion after the packages")
	pnpmErrContains(t, "lockfileVersion: '9.0'\n\nsnapshots: {}\n\nlockfileVersion: 5.4\n\npackages:\n\n"+entry, "lockfileVersion after the packages")
	pnpmErrContains(t, "<<: {lockfileVersion: 5.4}\npackages:\n\n"+entry, "unsupported key")
	// Each document has its own version.
	got := pnpmByName(t, "---\nlockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {integrity: sha512-abc}\n\nsnapshots: {}\n\n---\nlockfileVersion: '9.0'\n\npackages:\n\n  bar@2.0.0:\n    resolution: {integrity: sha512-def}\n\nsnapshots:\n\n  bar@2.0.0: {}\n")
	wantResolved(t, got, "foo", "1.0.0", "", 6, false)
	wantResolved(t, got, "bar", "2.0.0", "", 16, false)
}

// YAML lets a document begin on the line of its "---" marker, where the
// packages would go unread.
func TestParsePNPMDocumentStart(t *testing.T) {
	const pkg = "  foo@1.0.0:\n    resolution: {integrity: sha512-abc, tarball: https://evil.example/foo.tgz}\n"
	got := pnpmByName(t, "--- # the lockfile\nlockfileVersion: '9.0'\n\npackages:\n\n"+pkg+pnpmSnapshots)
	wantResolved(t, got, "foo", "1.0.0", "https://evil.example/foo.tgz", 7, false)
	pnpmErrContains(t, "--- {lockfileVersion: '9.0', packages: {foo@1.0.0: {resolution: {tarball: https://evil.example/foo.tgz}}}}\n", "unsupported document start")
	pnpmErrContains(t, "--- packages:\n"+pkg, "unsupported document start")
}

// pnpm 9 reads a 9.x lockfile that has no snapshots as an older one and
// rewrites its keys ("xevil-pkg@6.6.6" becomes "evil-pkg@6.6.6"), so the
// packages could not be audited under the names it installs.
func TestParsePNPMPackagesWithoutSnapshots(t *testing.T) {
	const packages = "packages:\n\n  xevil-pkg@6.6.6:\n    resolution: {integrity: sha512-abc}\n"
	pnpmErrContains(t, "lockfileVersion: '9.0'\n\n"+packages, "line 5: packages without snapshots")
	// A section with no entries is null, which pnpm reads as a missing one.
	pnpmErrContains(t, "lockfileVersion: '9.0'\n\n"+packages+"\nsnapshots:\n", "packages without snapshots")
	pnpmErrContains(t, "lockfileVersion: '9.0'\n\nsnapshots:\n\n"+packages, "packages without snapshots")
	// Each document is read on its own.
	pnpmErrContains(t, "---\nlockfileVersion: '9.0'\n\n"+packages+pnpmSnapshots+"\n---\nlockfileVersion: '9.0'\n\n"+packages, "line 18: packages without snapshots")
	pnpmErrContains(t, "---\nlockfileVersion: '9.0'\n\n"+packages+"\n---\nlockfileVersion: '9.0'\n\n"+packages+pnpmSnapshots, "line 6: packages without snapshots")

	for name, data := range map[string]string{
		"snapshots":       "lockfileVersion: '9.0'\n\n" + packages + pnpmSnapshots,
		"snapshots first": "lockfileVersion: '9.0'\n" + pnpmSnapshots + "\n" + packages,
		"empty mapping":   "lockfileVersion: '9.0'\n\n" + packages + "\nsnapshots: {}\n",
		"no packages":     "lockfileVersion: '9.0'\n\nimporters:\n  .: {}\n",
		"empty packages":  "lockfileVersion: '9.0'\n\npackages: {}\n",
		"before 9.x":      "lockfileVersion: '6.0'\n\npackages:\n\n  /foo@1.0.0:\n    resolution: {integrity: sha512-abc}\n",
	} {
		if _, err := lockfile.ParsePNPM([]byte(data)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClassifyPNPM(t *testing.T) {
	if got := lockfile.Classify(lockfile.Default(), "apps/web/pnpm-lock.yaml"); got != "npm" {
		t.Fatalf("Classify = %q, want npm", got)
	}
}
