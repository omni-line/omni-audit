# Maintainers

Omni Audit is maintained by the Omni Line team.

## Current maintainers

| Name | GitHub | Role |
| --- | --- | --- |
| Omni Line | [@omni-line](https://github.com/omni-line) | Project owner |
| Adriano Ferreira | [@adrianosferreira](https://github.com/adrianosferreira) | Maintainer |

## Responsibilities

- Review and merge pull requests
- Triage issues and security reports
- Cut SemVer releases via tagged GitHub Releases (GoReleaser)
- Keep CI green and dependency surface minimal
- Merge the data refresh PRs and release so binaries carry fresh data

## Data refresh

Scans are offline, so the data is only as fresh as the last release:

- **Malicious packages** come from `github.com/omni-line/mal-check`. mal-check rebuilds its snapshot weekly and releases a patch version when the PR merges. Dependabot (`gomod`, weekly) then opens the bump here.
- **Popular-package corpus** (`internal/corpus`): `.github/workflows/update-corpus.yml` runs `make corpus` on the 1st of each month and opens a PR when a list changed. It refuses a run where an ecosystem fell back to its seed list or lost more than 10% of its names.

PRs opened with `GITHUB_TOKEN` don't trigger CI: close and reopen them before merging. Cut a release after merging either one; users only get the data from a release.

## Review expectations

- Aim to respond to PRs within **5 business days**
- At least one maintainer approval is required before merge to `main`
- Release tags (`vX.Y.Z`) may only be created by maintainers

## Becoming a maintainer

Active, trusted contributors may be invited by existing maintainers. Ask in a
GitHub Discussion or by emailing the maintainers listed above via the org.
