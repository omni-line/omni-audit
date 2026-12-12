package npm_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/omni-line/omni-audit/internal/manifest"
	"github.com/omni-line/omni-audit/internal/manifest/npm"
)

const workspace = `packages:
  - 'packages/*'

catalog:
  chalk: 5.4.1
  '@types/node': "^22.0.0"  # pinned for CI
  react: ^18.0.0

catalogs:
  frontend:
    react: ^19.0.0
    vite: 6.0.0
  legacy:
    chalk: 4.1.2
`

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestResolveCatalogs(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "pnpm-workspace.yaml"), workspace)
	pkg := filepath.Join(root, "packages", "app", "package.json")
	write(t, pkg, "{}")

	deps := []manifest.Dependency{
		{Name: "chalk", Version: "catalog:"},
		{Name: "react", Version: "catalog:frontend"},
		{Name: "@types/node", Version: "catalog:default"},
		{Name: "chalk-legacy", Version: "catalog:legacy"},
		{Name: "missing", Version: "catalog:"},
		{Name: "no-such-catalog", Version: "catalog:nope"},
		{Name: "lodash", Version: "^4.0.0"},
	}
	got := index(npm.ResolveCatalogs(root, pkg, deps))
	want := map[string]string{
		"chalk":           "5.4.1",
		"react":           "^19.0.0",
		"@types/node":     "^22.0.0",
		"chalk-legacy":    "",
		"missing":         "",
		"no-such-catalog": "",
		"lodash":          "^4.0.0",
	}
	for name, v := range want {
		d, ok := got[name]
		if !ok || d.Version != v {
			t.Errorf("%s = %+v, want version %q", name, d, v)
		}
	}
}

func TestResolveCatalogsNearestFileWins(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "pnpm-workspace.yaml"), "catalog:\n  chalk: 5.6.1\n")
	write(t, filepath.Join(root, "sub", "pnpm-workspace.yaml"), "catalog:\n  react: 18.0.0\n")
	pkg := filepath.Join(root, "sub", "app", "package.json")
	write(t, pkg, "{}")

	deps := []manifest.Dependency{
		{Name: "chalk", Version: "catalog:"},
		{Name: "react", Version: "catalog:"},
	}
	got := index(npm.ResolveCatalogs(root, pkg, deps))
	if got["chalk"].Version != "" {
		t.Errorf("chalk = %q, want empty: nearest file has no chalk entry", got["chalk"].Version)
	}
	if got["react"].Version != "18.0.0" {
		t.Errorf("react = %q, want 18.0.0", got["react"].Version)
	}
}

func TestResolveCatalogsWithoutWorkspaceFile(t *testing.T) {
	root := t.TempDir()
	pkg := filepath.Join(root, "package.json")
	write(t, pkg, "{}")
	got := npm.ResolveCatalogs(root, pkg, []manifest.Dependency{{Name: "chalk", Version: "catalog:"}})
	if got[0].Version != "" {
		t.Errorf("version = %q, want empty and never the catalog token", got[0].Version)
	}
}
