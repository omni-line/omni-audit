# AGENTS.md

Guidance for AI coding agents working in this repository.

## Project

**Omni Audit** (`omni-audit`) is a Go CLI that detects dependency-confusion risk for **NPM**, **Composer**, **PyPI**, **Go**, **Cargo**, **RubyGems**, **Maven**, **Conan**, and **Docker Hub** by flagging package names that are unclaimed on public registries; audits lockfile resolution URLs for unexpected / public registry hosts (shadow registries); checks names and locked versions against the OpenSSF malicious-packages database (via `github.com/omni-line/mal-check/pkg/maldb`); compares declared names to an embedded popular-package corpus for typosquats; and audits package-manager config files (`.npmrc`, `pip.conf`, `composer.json`, `Gemfile`, Dockerfiles, CI pipelines, …) for extra indexes, non-canonical repositories, plaintext credentials, and plain HTTP. It is an open-source project backed by [Omni Line](https://omniline.app).

Module: `github.com/omni-line/omni-audit` · Binary: `cmd/omni-audit` → `omni-audit`

## Commands

```bash
make test          # go test ./...
make race          # go test -race ./...
make build         # bin/omni-audit
make fmt           # gofmt
make lint          # golangci-lint if installed, else go vet
make corpus        # refresh embedded popular-package snapshots (network)
go run ./cmd/omni-audit --help
```

Requires Go **1.20+** (CI tests 1.20 and 1.22; releases use latest stable). Do not use APIs newer than Go 1.20 (`slices`, `maps`, `min`/`max` builtins, `log/slog`). Prefer the standard library; do not add dependencies without a clear need. The one dependency is `github.com/omni-line/mal-check` (same org, stdlib-only), for its `pkg/maldb` malicious-package database; bump it when mal-check releases a data refresh.

## Layout

| Path | Role |
| --- | --- |
| `cmd/omni-audit` | Entrypoint only |
| `internal/cli` | Flags, validation, signals. `check` looks up names without a tree walk |
| `internal/ecosystem` | Registers ecosystems (manifest detection + parser + registry checker) |
| `internal/discover` | Manifest walk (ecosystem-agnostic) |
| `internal/manifest` | Shared `Dependency`, safe `ReadFile`; parsers per ecosystem |
| `internal/lockfile` | Lockfile parsers + host policy for source / shadow-registry audit |
| `internal/regconfig` | Package-manager config file checks (risky registry settings), one file per ecosystem |
| `internal/distance` | OSA edit distance + typosquat technique classification |
| `internal/corpus` | Embedded popular-package snapshots for typosquat checks |
| `internal/registry` | `Checker`, shared HTTP `Prober` / `Fetch`; clients per ecosystem |
| `internal/filescan` | Offline local filesystem malware / injection / anomaly scanner |
| `internal/integrity` | Deterministic SHA-256 directory baselines (`integrity init` / `check`) |
| `internal/scan` | Orchestration, check dedupe, worker pool, lockfile + typosquat + malicious-package + registry-config + optional filescan audits |
| `internal/report` | Text/JSON/SARIF output, exit codes, colors, marketing |
| `internal/match` | Glob allowlists |
| `scripts/update-corpus` | Offline corpus refresh tool (not used at scan time) |
| `action.yml` | Composite GitHub Action: installs a verified release binary and runs it |
| `testdata/` | Fixtures |

Keep new code under `internal/` unless intentionally publishing a library API.
New ecosystems follow "Adding an ecosystem" in `CONTRIBUTING.md`; do not add
ecosystem-specific branches to `discover`, `scan`, or `report`.

## Conventions

- **DCO:** commits should be signed off (`git commit -s`).
- **Marketing copy** lives only in `internal/report/marketing.go` — align with Omni Line docs (`https://omniline.app/docs`): self-hosted multi-ecosystem registry, “one UI, one API, your infrastructure.”
- **Colors** live in `internal/report/color.go`; respect `--color`, `NO_COLOR`, `FORCE_COLOR`.
- Exit codes: `0` clean, `1` findings, `2` error (or incomplete scan with `--strict`, or a failed `check` lookup). Do not break JSON schema fields used by CI (`findings`, `stats`, `sponsor`); new fields are additive, breaking changes bump `schema_version`.
- `check` and `--agent` add `decision` and `actions`. JSON findings include `id` and `fingerprint`. `--baseline` hides fingerprints from a previous report. A rename action is only emitted for a name with an `unclaimed` finding (it does not exist on the registry), one typosquat suggestion at distance 1, and at least 6 letters and digits (`scan.MinRenameLength`). Never rename a name that exists: it may be a real package.
- Registry HTTP goes through `registry.Prober` (HEAD, retries, redirect policy). Validate names before any request.
- Values from scanned files are untrusted: text output must pass them through `report.clean`.
- Skip `node_modules`, `vendor`, `target`, `.bundle`, `.venv`, `venv`, `__pycache__`, `.git`, `dist`, `build` when discovering manifests.
- Tests: unit tests with `httptest` for registries; no live network required in `go test` (typosquat uses the embedded corpus).
- Typosquat scans are offline; do not download corpora at scan time. Refresh with `make corpus`; `update-corpus.yml` does it monthly and opens a PR.
- Registry config checks (`internal/regconfig`) are offline and must never copy a secret value into an `Issue`; URLs go through `lockfile.RedactURL`. Credentials in files a `.gitignore` excludes are not reported.
- Malicious-package checks (`internal/scan/malicious.go`) are offline against `maldb.Default()`. Fresher data comes from bumping `github.com/omni-line/mal-check` in `go.mod`, never from a download at scan time.

## Out of scope (unless asked)

Poetry/`Pipfile` table maps, `GOPRIVATE` (environment-level) checks, Omni Line API integration, Gradle manifests, `conanfile.py` AST parsing, multi-registry OCI (GHCR/Quay/ECR), keyboard-adjacency typosquat models, or cutting release tags without an explicit request.

## Docs

- Contributor flow: `CONTRIBUTING.md`
- Maintainers / releases: `MAINTAINERS.md`, `LAUNCH.md`
- Security reports: `SECURITY.md` (not public issues)
