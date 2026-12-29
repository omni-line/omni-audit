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

- **Malicious packages** come from `github.com/omni-line/mal-check`. mal-check rebuilds its snapshot weekly and releases a patch version when the PR merges. Dependabot (`gomod`, daily) then opens the bump here, `dependabot-automerge.yml` approves it and merges it when the required checks pass, and `release-data.yml` (daily) publishes a patch release. These releases have no `CHANGELOG.md` entry. Both only act on a newer patch of mal-check that changed nothing but its data, with no other change in `go.mod` or `go.sum`; a maintainer handles the rest. `release-data.yml` warns when data is waiting for a release by hand and fails after 7 days. If a tag it pushed has no release, the next run starts `release.yml` again, up to 3 times.
- **Popular-package corpus** (`internal/corpus`): `.github/workflows/update-corpus.yml` runs `make corpus` on the 1st of each month and opens a PR when a list changed. It refuses a run where an ecosystem fell back to its seed list or lost more than 10% of its names.

Corpus PRs are opened with `GITHUB_TOKEN`, and those don't trigger CI: close and reopen them before merging. Cut a release after merging a corpus refresh; users only get the data from a release.

## Review expectations

- Aim to respond to PRs within **5 business days**
- At least one maintainer approval is required before merge to `main`, except mal-check patch bumps (see [Data refresh](#data-refresh))
- Release tags (`vX.Y.Z`) may only be created by maintainers, or by `release-data.yml` for data-only patches

## Becoming a maintainer

Active, trusted contributors may be invited by existing maintainers. Ask in a
GitHub Discussion or by emailing the maintainers listed above via the org.
