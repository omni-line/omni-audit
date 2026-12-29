#!/usr/bin/env bash
# Tests check-mal-check-bump.sh and plan-data-release.sh in throwaway
# repositories. "go" and "gh" are replaced by stubs, so it needs no network.
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mod=github.com/omni-line/mal-check
mkdir "$work/bin"

# go mod download -json MOD@VERSION: v1.2.9 does not exist, v1.2.5 adds code,
# v1.2.6 changes no data, the others change only data and docs.
cat > "$work/bin/go" <<'STUB'
#!/usr/bin/env bash
v=${4##*@}
[ "$v" != v1.2.9 ] || exit 1
d=$WORK/mod/$v
mkdir -p "$d/pkg/maldb" "$d/.github"
echo "package maldb" > "$d/pkg/maldb/maldb.go"
echo "$v" > "$d/README.md"
echo "$v" > "$d/.github/ci.yml"
echo "$v" > "$d/pkg/maldb/meta.json"
echo "$v" > "$d/pkg/maldb/malicious.json.gz"
[ "$v" != v1.2.5 ] || echo "package maldb" > "$d/pkg/maldb/extra.go"
[ "$v" != v1.2.6 ] || echo v1.2.3 > "$d/pkg/maldb/malicious.json.gz"
echo "{\"Path\":\"${4%@*}\",\"Version\":\"$v\",\"Dir\":\"$d\",\"Sum\":\"h1:$v=\",\"GoModSum\":\"h1:mod=\"}"
STUB
cat > "$work/bin/gh" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *"/runs?"*) printf '%s' "$RUNS" ;;
  *"/releases?"*) printf '%s' "$PUBLISHED" ;;
  *) echo "unexpected: gh $*" >&2; exit 9 ;;
esac
STUB
chmod +x "$work/bin/go" "$work/bin/gh"
export WORK=$work PATH="$work/bin:$PATH" RUNS="" PUBLISHED=""
export GITHUB_REPOSITORY=o/r GITHUB_STEP_SUMMARY=/dev/null GITHUB_OUTPUT=$work/output

failed=0
report() { # name, want, got
  if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: want '$2', got '$3'"; failed=1; fi
}
commit() { git add -A; git commit -q --allow-empty -m "${1:-change}"; }
bump() { # version
  printf 'module x\n\ngo 1.20\n\nrequire %s %s\n' "$mod" "$1" > go.mod
  printf '%s %s h1:%s=\n%s %s/go.mod h1:mod=\n' "$mod" "$1" "$1" "$mod" "$1" > go.sum
}
repo() { # a repository released as v0.1.0 with mal-check v1.2.3
  rm -rf "$work/repo"
  git init -q "$work/repo"
  cd "$work/repo"
  git config user.name test
  git config user.email test@example.com
  bump v1.2.3
  echo "package main" > main.go
  commit base
  git tag -a v0.1.0 -m v0.1.0
}

check() { # name, want exit code
  commit
  local rc=0
  "$scripts/check-mal-check-bump.sh" v0.1.0 HEAD > /dev/null 2>&1 || rc=$?
  report "check: $1" "$2" "$rc"
}
repo; bump v1.2.4; check "data-only patch" 0
repo; bump v1.2.10; check "patch compared as a number" 0
repo; bump v1.2.2; check "downgrade" 1
repo; bump v1.3.0; check "minor bump" 1
repo; bump v1.2.4-rc.1; check "pre-release" 1
repo; bump v1.2.5; check "mal-check patch with code" 1
repo; bump v1.2.6; check "mal-check patch without data" 1
repo; bump v1.2.9; check "missing version is an error" 2
repo; bump v1.2.4; sed 's/^go 1.20/go 1.21/' go.mod > t && mv t go.mod; check "go directive" 1
repo; bump v1.2.4; echo "toolchain go1.22.0" >> go.mod; check "toolchain" 1
repo; bump v1.2.4; echo "require example.com/y v1.0.0 // indirect" >> go.mod; check "extra dependency" 1
repo; bump v1.2.4; echo "replace $mod => ../x" >> go.mod; check "replace" 1
repo; bump v1.2.4; echo "example.com/y v1.0.0 h1:x=" >> go.sum; check "extra checksum" 1
repo; bump v1.2.4; sed 's/h1:v1.2.4=/h1:other=/' go.sum > t && mv t go.sum; check "wrong checksum" 1

plan() { # name, want "exit code action tag"
  local rc=0
  : > "$GITHUB_OUTPUT"
  "$scripts/plan-data-release.sh" > /dev/null 2>&1 || rc=$?
  report "plan: $1" "$2" "$rc $(sed -n 's/^action=//p' "$GITHUB_OUTPUT") $(sed -n 's/^tag=//p' "$GITHUB_OUTPUT")"
}
repo; plan "nothing new" "0  "
repo; bump v1.2.4; echo docs > README.md; commit; plan "data and docs" "0 tag v0.1.1"
echo "// x" >> main.go; commit; plan "data and code" "0  "
repo; bump v1.2.5; commit; plan "mal-check patch with code" "0  "
repo; bump v1.2.9; commit; plan "missing version is an error" "1  "
repo; bump v1.2.4; echo "// x" >> main.go
GIT_COMMITTER_DATE="2020-01-01T00:00:00Z" commit; plan "data waiting too long" "1  "

bot_tag() {
  repo; bump v1.2.4; commit
  git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    tag -a v0.1.1 -m v0.1.1
}
bot_tag
RUNS=""; PUBLISHED=""; plan "tag, no run" "0 dispatch v0.1.1"
RUNS=$'failure\n'; plan "tag, one failure" "0 dispatch v0.1.1"
RUNS=$'failure\nfailure\nfailure\n'; plan "tag, three failures" "1  "
RUNS=$'active\nfailure\n'; plan "tag, still running" "0  "
RUNS=$'success\nfailure\n'; PUBLISHED=v0.1.1; plan "tag, released" "0  "
RUNS=$'failure\n'; plan "published, release.yml failed" "1  "
RUNS=""; plan "published, runs expired" "0  "
bump v1.2.7; commit; plan "runs expired, new data" "0 tag v0.1.2"

exit "$failed"
