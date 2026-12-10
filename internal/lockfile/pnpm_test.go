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
	v9 := func(body string) string { return "lockfileVersion: '9.0'\n\npackages:\n\n" + body }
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
			if deps, err := lockfile.ParsePNPM([]byte(data)); err == nil {
				t.Fatalf("want an error, got %+v", deps)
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
	const data = "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: {directory:., tarball: https://evil.example/foo.tgz}\n"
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
		data := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: " + res + "\n"
		got := pnpmByName(t, data)
		wantResolved(t, got, "foo", "1.0.0", "https://evil.example/foo.tgz", 6, false)
	}
}

// YAML reads a lone CR as a line break, so a CR cannot hide an entry or a
// field inside another line.
func TestParsePNPMCarriageReturns(t *testing.T) {
	for name, sep := range map[string]string{"CR": "\r", "CRLF": "\r\n"} {
		data := strings.ReplaceAll("lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    deprecated: x\n    resolution: {tarball: https://evil.example/foo.tgz}\n\n  bar@2.0.0:\n    resolution: {tarball: https://evil.example/bar.tgz}\n", "\n", sep)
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
		data := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: " + res + "\n"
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

func TestClassifyPNPM(t *testing.T) {
	if got := lockfile.Classify(lockfile.Default(), "apps/web/pnpm-lock.yaml"); got != "npm" {
		t.Fatalf("Classify = %q, want npm", got)
	}
}
