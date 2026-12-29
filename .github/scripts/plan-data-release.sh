#!/usr/bin/env bash
# Decides what release-data.yml does, and writes it to $GITHUB_OUTPUT:
#   action=tag tag=vX.Y.Z mal_check=vX.Y.Z   tag HEAD and release it
#   action=dispatch tag=vX.Y.Z               release a tag whose release never ran or failed
# No action means there is nothing to do. Needs GH_TOKEN and GITHUB_REPOSITORY.
set -euo pipefail

mod=github.com/omni-line/mal-check
bot='<41898282+github-actions[bot]@users.noreply.github.com>'
max_runs=3   # release.yml attempts for one tag before a person must look
max_days=7   # how long new data may wait for a release by hand

out() { echo "$1" >> "$GITHUB_OUTPUT"; }
note() { echo "$1"; echo "$1" >> "$GITHUB_STEP_SUMMARY"; }
fail() { echo "::error::$1"; echo "$1" >> "$GITHUB_STEP_SUMMARY"; exit 1; }

last=$(git tag --list 'v*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n1 || true)
[ -n "$last" ] || fail "no vX.Y.Z tag to count from"

# A tag this workflow pushed is only done when release.yml succeeded on it.
if [ "$(git for-each-ref --format='%(taggeremail)' "refs/tags/$last")" = "$bot" ]; then
  runs=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/release.yml/runs?branch=$last&per_page=100" \
    -q '.workflow_runs[] | if .status == "completed" then .conclusion else "active" end')
  if ! grep -qx success <<<"$runs"; then
    if grep -qx active <<<"$runs"; then
      note "The release of $last is still running."
      exit 0
    fi
    published=$(gh api "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
      -q ".[] | select(.tag_name == \"$last\" and .draft == false) | .tag_name")
    count=$(grep -c . <<<"$runs" || true)
    if [ -z "$published" ]; then
      [ "$count" -lt "$max_runs" ] || fail "release.yml failed $count times on $last; release it by hand"
      echo "::warning::$last has a tag but no release; starting release.yml again"
      note "$last has a tag but no release after $count runs; starting release.yml again."
      out "action=dispatch"
      out "tag=$last"
      exit 0
    fi
    # GitHub deletes old runs (after 90 days at most), so a published release
    # with no runs left is an old one, not a broken one.
    [ "$count" -eq 0 ] || fail "$last is published but release.yml did not finish; check its attestations by hand"
  fi
fi

version() { git show "$1:go.mod" | awk -v m="$mod" '$1 == "require" && $2 == m { print $3 } $1 == m { print $2 }'; }
old=$(version "$last")
new=$(version HEAD)
if [ "$old" = "$new" ]; then
  note "mal-check is still $new since $last; nothing to release."
  exit 0
fi

# Workflows and Markdown don't ship in the binary; everything else does.
why=""
other=$(git diff --name-only "$last" HEAD -- . \
  ':(exclude)go.mod' ':(exclude)go.sum' \
  ':(exclude).github/' ':(exclude,glob)**/*.md' | paste -sd ' ' -)
if [ -n "$other" ]; then
  why="other changes since $last: $other"
else
  rc=0
  why=$("$(dirname "$0")/check-mal-check-bump.sh" "$last" HEAD) || rc=$?
  case $rc in
    0) why="" ;;
    1) ;;
    *) fail "could not check the mal-check bump since $last" ;;
  esac
fi

if [ -n "$why" ]; then
  # A warning is easy to miss, so fail the run once the data has waited a while.
  since=$(git log --first-parent --format=%ct "$last..HEAD" -- go.mod | tail -n1)
  days=$(( ($(date +%s) - since) / 86400 ))
  msg="mal-check $new is waiting for a release by hand ($days days): $why"
  [ "$days" -lt "$max_days" ] || fail "$msg"
  echo "::warning::$msg"
  note "$msg"
  exit 0
fi

IFS=. read -r major minor patch <<<"${last#v}"
out "action=tag"
out "tag=v${major}.${minor}.$((patch + 1))"
out "mal_check=$new"
note "mal-check $old to $new is all that changed since $last; releasing v${major}.${minor}.$((patch + 1))."
