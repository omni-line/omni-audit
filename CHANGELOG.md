# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.15.2] — 2026-12-15

### Changed

- The malicious-package database is the OpenSSF malicious-packages snapshot of 2026-12-15 (`github.com/omni-line/mal-check` v0.2.2): 243,155 records, up from 243,034 in the 2026-12-11 snapshot. New records include MAL-2026-21797 (PyPI `anthropic-utils` 0.28.1 and 0.28.2) and MAL-2026-21798 (PyPI `claude-utils` 1.0.0, 1.0.2, and 1.0.3)

## [0.15.1] — 2026-12-14

### Fixed

- `rename` actions are only emitted for names that do not exist on the registry (an `unclaimed` finding), and only for names of at least 6 letters and digits. Real packages one edit from popular ones were renamed with `confidence: high`, which an agent applies on its own: `authx` to `authy`, `ava-sdk` to `a2a-sdk`, `anbutils` to `adbutils` on PyPI. A published typosquat such as `crossenv` is still blocked, but a person picks the replacement. When the registry lookup fails or is skipped (`--no-unclaimed`), nothing is renamed. The typosquat finding and the `block` decision are unchanged (#31)

## [0.15.0] — 2026-12-14

### Added

- Offline local filesystem malware / injection scanner (`omni-audit filescan`, or `--filescan` / `--only filesystem` on a tree scan; `reason=filesystem`, SARIF rule `OA007`). Layers: SHA-256 IOCs (embedded catalog plus `--custom-hashes`), declarative webshell/miner signatures, context-aware PHP/JS/Python/Shell/CI patterns that require obfuscation or untrusted input plus a dangerous sink, magic-byte vs extension mismatches, Trojan Source / bidirectional Unicode, and high-entropy lines next to sinks (entropy skips `dist/`/`build/`/`vendor/`/`node_modules/`/`*.min.js`/lockfiles; those trees are still scanned for signatures and patterns). Large files are fully hashed for IOCs with a 2 MiB content prefix; a missing root exits 2. Pattern correlation is a single pass with overlapping chunks on long minified lines. `.d.ts` is skipped for JS pattern rules; credential exfil requires a read/env access; zero-width Trojan Source only flags when between identifier characters (not JSON/`.d.ts`)
- Directory integrity baselines: `omni-audit integrity init` writes a deterministic SHA-256 manifest; `omni-audit integrity check` reports added, modified, and deleted files as `reason=integrity` (SARIF rule `OA008`). The manifest is omitted by exact path; paths are escaped for `#`/tabs; VCS/caches are skipped but `vendor`/`dist`/`node_modules` are included

## [0.14.1] — 2026-12-12

### Fixed

- pnpm `catalog:` and `catalog:<name>` dependencies are resolved from the nearest `pnpm-workspace.yaml` before the malicious-package check, so a clean pin no longer reports as unpinned. A missing entry keeps the package with an empty version.

## [0.14.0] — 2026-12-11

### Added

- `check` takes a name with an exact version (`chalk@5.6.2`, `requests==2.32.3`, `module@v1.2.3`, `vendor/name:1.2.3`, `group:artifact:1.2.3`; `name@1.2.3` for Cargo and RubyGems) and checks that version against the malicious-package database, so a clean version of a once-hijacked package is `allow`. A range is a usage error. Docker and Conan names take no version
- Malicious findings for a package with only some malicious versions carry `affected_versions`, the versions and ranges the advisories list

### Fixed

- A `check` of a bare name with some malicious versions no longer says `"" is not pinned`; the message lists the affected versions and asks for a version outside them (#30)

## [0.13.1] — 2026-12-11

### Changed

- The malicious-package database is the OpenSSF malicious-packages snapshot of 2026-12-11 (`github.com/omni-line/mal-check` v0.2.1): 243,034 records, up from 239,358 in the 2026-10-20 snapshot that 0.13.0 carried
- The popular-package lists used for typosquat checks were refreshed on 2026-12-11. Counts are unchanged; new names include 1,991 for npm, 1,577 for Docker Hub, and 934 for PyPI

### Fixed

- `make corpus` (`scripts/update-corpus`) works again. ecosyste.ms caps pagination at page 100, so npm fell back to its seed list at page 101, and fetching full package records ran Docker Hub into the 30-minute deadline. The tool now reads package names only, 1,000 per page, and retries network errors, 429, and 5xx responses

## [0.13.0] — 2026-12-10

### Added

- `pnpm-lock.yaml` (lockfileVersion 5.x, 6.x, and 9.x) is read as an npm lockfile. Locked versions feed the malicious-package check, so a declaration such as `"chalk": "catalog:"` is judged by the version pnpm installed instead of being reported as not pinned. Tarball, git, and runtime (node, deno, bun) download URLs are audited for source (`shadow_registry`), and so is the `registry` field of a resolution in lockfiles before 9.x, which pnpm 7 and earlier download from; pnpm records registry URLs only with `lockfileIncludeTarballUrl`, and entries without a URL do not count toward `stats.resolved_packages`. `--installed` compares `node_modules/.pnpm` packages with it. Directory (`file:`) dependencies count as locked and are not checked as registry packages; a registry package with the same name and version is still checked. Each entry is read as pnpm reads it: the name and version come from the key, and the resolution type alone picks what is fetched, so a `directory` field without the type, or a tarball beside it, does not hide a download. Resolution mappings that span lines and quoted, escaped, or commented values are read in full; a lockfile the parser cannot read as pnpm does (an unclosed resolution, a URL that is null, on a line of its own, in a block scalar, or that does not parse, anchors, aliases, or tags, a quoted or flow value left open across lines, an entry without a name, a name or version that contradicts the key or would change the registry URL, a resolution, name, or version in a snapshot, 9.x packages without snapshots, a resolution type pnpm does not fetch itself, other indentation, a `lockfileVersion` that is unreadable or comes after the packages) is reported as a lockfile warning instead of being read in part

### Fixed

- Lockfile resolution hosts are compared as clients read them. Only ASCII letters are lowercased, so a host such as `regİstry.example` no longer matches `--expected-host registry.example`; a host that is not plain ASCII, or an `http(s)` URL whose host cannot be read (a percent-escape, a missing `//`), is reported as `shadow_registry` instead of being skipped. `--expected-host` takes an internationalized name in its `xn--` form, and credentials in a URL that does not parse are redacted
- The GitHub Action no longer needs `unzip` on Windows runners. Newer `windows-latest` images ship without it, so the install step failed with `unzip: command not found`; the release zip is now extracted with Windows PowerShell

## [0.12.1] — 2026-12-08

### Changed

- Reworded the Omni Line copy in the text report, the JSON `sponsor` message, and the shadow-registry remediation: Virtual Registries are described as one URL for internal and public packages


## [0.12.0] — 2026-11-21

### Added

- Offline install-hook audit (`reason=install_hook`, SARIF rule `OA006`). Project `setup.py`, `.pth`, `binding.gyp`, and npm lifecycle scripts (plus the one local file they invoke) are scanned for a shell downloader, decode-then-execute, or credential-plus-network pattern. A lifecycle script by itself is not a finding. `--installed` also scans `node_modules` and virtualenvs, which the default walk skips, and flags an npm package whose name or version is not in the nearest lockfile (`not_in_lockfile`, `version_mismatch`). Disable with `--no-install-hook`. `--ignore` skips a package; `--safe-namespace` does not

## [0.11.0] — 2026-11-15

### Added

- `omni-audit check --ecosystem <name> <package>` looks up proposed names without walking a tree. It reports unclaimed names, typosquats, and known malicious packages. JSON includes `decision` (`allow`, `block`, `unknown`) and `actions` (a `rename` when a typosquat has one suggestion at distance 1). A failed registry lookup exits 2 so an unknown name is not treated as safe
- `--agent` writes compact JSON without marketing and includes `decision` and `actions` for both `check` and a tree scan
- JSON findings include `id` (`OA001`–`OA005`) and `fingerprint`. `--baseline` accepts a previous JSON report or `{"fingerprints":[...]}` and hides matching findings (`stats.suppressed`)
- The agent skill documents `check`, `--agent`, and `--baseline` for deciding whether a name is safe to add

## [0.10.0] — 2026-10-22

### Added

- `--only` runs just the named checks (`unclaimed`, `shadow_registry`,
  `typosquat`, `malicious`, `registry_config`; the same names as `reason`).
  `--only malicious,typosquat,registry_config` scans fully offline
- `--no-unclaimed` (skip the public-registry checks, the only network step) and
  `--no-sources` (skip shadow-registry findings; lockfiles are still checked for
  malicious versions)
- `checks` in JSON lists the checks that ran; the text clean message names only
  those checks
- GitHub Action (`uses: omni-line/omni-audit@<tag>`): installs the release
  binary for the runner after verifying `checksums.txt`, runs the scan, and can
  write SARIF for code scanning

### Changed

- Dependabot keeps `github.com/omni-line/mal-check` (the malicious-package
  data) and the SHA-pinned workflow actions up to date weekly

## [0.9.1] — 2026-10-22

### Fixed

- Scope-peer typosquat check no longer reports one popular package as a typo of
  another in the same namespace (`laravel/sail` vs `laravel/pail`)

## [0.9.0] — 2026-10-22

### Added

- Offline registry configuration audit (`reason=registry_config`, SARIF rule
  `OA005`, risk in `kind`). Checks `.npmrc`, `.yarnrc.yml`, `.yarnrc`,
  `pip.conf` / `pip.ini`, requirements and constraints files, `pyproject.toml`
  (uv / Poetry), `uv.toml`, `Pipfile`, `composer.json`, Composer `auth.json`,
  `Gemfile` / `gems.rb`, `.cargo/config.toml` / `credentials.toml`, Maven
  `settings.xml`, and pip / uv commands in Dockerfiles, CI pipelines,
  Makefiles, and shell scripts. Flags `--extra-index-url` and pipenv
  `install_search_all_sources` (`extra_index`), uv `unsafe-*` index strategies,
  Composer `"canonical": false`, multiple global Gemfile sources (all `high`),
  plaintext registry credentials (`high`; never printed, skipped in
  `.gitignore`d files), and plain HTTP / disabled TLS (`medium`). Disable with
  `--no-registry-config`
- `stats.config_files` in JSON; `config` warning kind

### Changed

- Scans of repositories with risky registry settings now report findings and
  exit `1` by default. Use `--no-registry-config` to keep the previous behavior
  while you fix them

## [0.8.0] — 2026-10-21

### Added

- Offline known-malicious-package check (`reason=malicious`, SARIF rule `OA004`):
  every lockfile resolution and declared dependency is checked against the
  OpenSSF malicious-packages (`MAL-`) database embedded from
  `github.com/omni-line/mal-check/pkg/maldb` (239k advisories). `critical` when
  the locked version (or every version) is malware, `high` when only some versions
  are and the declaration is not pinned. Disable with `--no-malicious`
- First module dependency: `github.com/omni-line/mal-check` (same org, stdlib
  only). Its Apache-2.0 data is attributed in `NOTICE` and `LICENSES/`
- Agent skill at `skills/omni-audit/SKILL.md`: installs a pinned, checksum-verified release, runs a first scan, infers flags from the repository, and proposes a CI step (GitHub Actions with SARIF, GitLab CI)

## [0.7.1] — 2026-10-03

### Security

- Reject FIFOs/devices in `manifest.ReadFile` via `Lstat` before open (and `O_NONBLOCK` on Unix) so hostile trees cannot hang CI
- Redact lockfile URL userinfo and common token query parameters in finding `url` / `resolved_url` (text, JSON, SARIF)
- Refuse HTTPS redirects to private, loopback, link-local, or cloud-metadata hosts

### Fixed

- Cap nested npm lockfile v1 `dependencies` walks at depth 64

### Changed

- Namespace ownership wiring uses `registry.Namespaced` instead of concrete client type asserts
- Shared worker-pool helper for package and namespace checks
- CI and `make cover` enforce a minimum 80% statement coverage
- CONTRIBUTING documents the full ecosystem checklist (corpus, lockfile, `PublicHosts`)

## [0.7.0] — 2026-10-03

### Added

- Typosquat detection: compare declared dependency names to an embedded popular-package corpus (and namespace peers) and report 1–2-edit near-misses as `reason=typosquat`
- SARIF rule `OA003` (`TyposquatPackageName`); additive finding fields `kind`, `distance`, `suggestions`, `technique`, `suggestion_url`, `message`, `target_rank`
- Flags `--distance`, `--allow`, `--scope`, `--no-scope-peers`, and `--no-typosquat`
- Severity value `medium` for lower-confidence typosquat peer findings; `--min-severity` accepts `medium`
- `make corpus` / `scripts/update-corpus` to refresh embedded snapshots

### Changed

- Default `omni-audit` run now performs dependency-confusion, typosquat, and lockfile source auditing in one pass
- Text/JSON marketing copy covers unclaimed names, typosquats, and shadow-registry bypasses

## [0.6.0] — 2026-10-03

### Added

- Lockfile source audit: parse `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `poetry.lock`, and `composer.lock` resolution URLs and flag dependencies that resolve from known public registries (or outside `--expected-host`)
- Finding reason `shadow_registry`, JSON field `resolved_url`, SARIF rule `OA002` (`UnexpectedPackageSource`)
- `--expected-host` to require lockfile resolutions to use specific internal registry hostnames

### Changed

- Default `omni-audit` run now performs dependency-confusion checks and lockfile source auditing in one pass
- Text/JSON marketing copy covers both unclaimed names and shadow-registry bypasses

## [0.5.0] — 2026-10-03

### Added

- Cargo: scan `Cargo.toml` dependency tables and check crate names on crates.io ([#2](https://github.com/omni-line/omni-audit/issues/2))
- RubyGems: scan `Gemfile` / `*.gemspec` and check names on rubygems.org ([#3](https://github.com/omni-line/omni-audit/issues/3))
- Maven: scan `pom.xml` coordinates (`groupId:artifactId`) against Maven Central ([#1](https://github.com/omni-line/omni-audit/issues/1))
- Conan: scan `conanfile.txt` `[requires]` / `[tool_requires]` against ConanCenter ([#5](https://github.com/omni-line/omni-audit/issues/5))
- Docker: scan `Dockerfile` `FROM` and Compose `image:` refs against Docker Hub (public namespace confusion) ([#4](https://github.com/omni-line/omni-audit/issues/4))
- Severity from namespace ownership for npm scopes and Packagist vendors (`critical` / `high` / `low`), with JSON `severity` / `namespace` / `namespace_status`, SARIF levels, a SEVERITY column in text output, and `--min-severity` for CI gating ([#6](https://github.com/omni-line/omni-audit/issues/6))
- Signed releases: keyless cosign signatures on `checksums.txt`, Syft SBOMs per archive, and GitHub build provenance attestations ([#7](https://github.com/omni-line/omni-audit/issues/7))

### Changed

- Discovery also skips Cargo `target/` and Bundler `.bundle/`

## [0.4.1] — 2026-10-02

### Fixed

- PyPI: projects registered with no releases (JSON API 404, Simple API 200) are no longer reported as unclaimed ([#8](https://github.com/omni-line/omni-audit/issues/8))

## [0.4.0] — 2026-09-30

### Added

- Go modules: scan `go.mod` `require` directives and check paths on `proxy.golang.org` (with module path escaping for uppercase segments)

## [0.3.0] — 2026-09-30

### Added

- `--format sarif` (SARIF 2.1.0) for GitHub code scanning and security dashboards
- Findings include `line`, `group` (manifest section), `registry`, `url`, and `remediation`; JSON adds `schema_version`, `complete`, `stats.unique_packages`, `stats.duration_ms`, and `warnings[].kind`
- Text output: aligned findings table with clickable `path:line`, per-ecosystem "How to fix" guidance, scan duration, and an explicit "incomplete" state instead of a green check when checks failed
- `--strict` (exit 2 on an incomplete scan), `--exclude` path globs, `--retries`
- `-v` / `--verbose` now shows package URLs and all warnings (previously a no-op)
- PyPI: PEP 735 `[dependency-groups]`, `requirements/*.txt`, line continuations, inline comments
- npm: aliases (`npm:real-pkg@^1`) are checked under the real package name
- Scanning a single manifest file (`omni-audit path/to/package.json`)

### Changed

- Registry checks use `HEAD` (falling back to `GET`) instead of downloading full metadata — e.g. 15 MB less per check for `typescript` on npm
- Each distinct package name is checked once per ecosystem, however many manifests declare it
- Transient registry errors (429 / 5xx / network) are retried with exponential backoff and `Retry-After`
- A malformed or unreadable manifest is now a warning instead of aborting the whole scan
- Findings and warnings are sorted deterministically
- Default `--timeout` is now `10s`; `--concurrency`, `--retries`, and `--timeout` are range-checked; malformed globs are rejected
- `-h` exits 0; SIGINT/SIGTERM cancel in-flight checks
- Internal: new `ecosystem` package so adding a registry needs no changes to discovery, scanning, or reporting
- Release binaries are built with the latest stable Go (`-trimpath`, reproducible timestamps); CI tests Go 1.20 and 1.22 on Linux, macOS, and Windows with `-race`, and runs `govulncheck`

### Fixed

- Security: values from scanned manifests are escaped in text output (terminal escape / bidi injection)
- Security: symlinked manifests resolving outside the scan root are skipped; FIFOs/devices are refused; manifests are capped at 10 MiB
- Security: package names are validated before any request (e.g. an npm name of `..` resolved to the registry root and was reported as claimed); HTTPS→HTTP redirects are refused
- npm: `file:`, `workspace:`, `link:`, git, and `user/repo` specs are no longer reported (they never resolve from the registry)
- Packagist: packages with only dev branches (`~dev` metadata) are no longer reported as unclaimed
- PyPI: PEP 503 normalization (`.` and runs of separators), strings in inline tables (`{include-group = ...}`) or comments inside TOML arrays are no longer treated as dependencies, `[[array.tables]]` headers end the previous section
- An explicit scan root named `build`, `dist`, `vendor`, etc. is scanned instead of silently skipped
- Version banner no longer shows `vv` for `v`-prefixed versions; `go install …@vX` builds report their module version

## [0.2.0] — 2026-09-30

### Added

- PyPI support: scan `requirements*.txt` and PEP 621 `pyproject.toml`, check package names on https://pypi.org
- Skip Python virtualenv / cache dirs (`.venv`, `venv`, `__pycache__`, `.tox`, `.mypy_cache`, `.pytest_cache`)

## [0.1.0] — 2026-09-30

### Added

- Initial Omni Audit CLI: dependency confusion checks for NPM (`package.json`) and Composer (`composer.json`)
- Text and JSON output formats with CI-friendly exit codes
- `--safe-namespace` and `--ignore` globs
- Omni Line marketing footer / JSON `sponsor` (suppressible via `--no-marketing`, `-q`, or `OMNI_AUDIT_NO_MARKETING`)
- ANSI terminal colors (`--color auto|always|never`, respects `NO_COLOR` / `FORCE_COLOR`)
- OSS project docs, CI, and GoReleaser release workflow
- `AGENTS.md` for AI coding agents

### Notes

- Marketing copy aligned with Omni Line docs positioning (self-hosted multi-ecosystem registry; links to https://omniline.app/docs)
