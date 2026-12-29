#!/usr/bin/env bash
# Usage: check-mal-check-bump.sh OLD_REF NEW_REF
#
# Succeeds only if go.mod and go.sum differ between the two commits by a
# forward patch bump of mal-check, and that mal-check version changed nothing
# but its data. Reads both commits with git and runs no code from them.
#
# Exit codes: 0 data-only bump, 1 needs a person (reason on stdout), 2 error.
set -euo pipefail

mod=github.com/omni-line/mal-check
old_ref=$1
new_ref=$2

tmp=$(mktemp -d)
rejected=0
reject() { echo "$*"; rejected=1; exit 1; }
# Any failure other than reject is an error, not a verdict.
finish() {
  rc=$?
  rm -rf "$tmp"
  if [ "$rc" -ne 0 ] && [ "$rejected" = 0 ]; then exit 2; fi
}
trap finish EXIT
for f in go.mod go.sum; do
  git show "$old_ref:$f" > "$tmp/old.$f"
  git show "$new_ref:$f" > "$tmp/new.$f"
done

version() { awk -v m="$mod" '$1 == "require" && $2 == m { print $3 } $1 == m { print $2 }' "$1"; }
old=$(version "$tmp/old.go.mod")
new=$(version "$tmp/new.go.mod")

semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
[[ $old =~ $semver ]] || reject "mal-check version '$old' is not vX.Y.Z"
old_patch=${BASH_REMATCH[3]}
[[ $new =~ $semver ]] || reject "mal-check version '$new' is not vX.Y.Z"
new_patch=${BASH_REMATCH[3]}
[ "${old%.*}" = "${new%.*}" ] || reject "mal-check $old to $new is not a patch bump"
[ "$new_patch" -gt "$old_patch" ] || reject "mal-check $old to $new is not a newer version"

# The go command checks both downloads against the public checksum database.
download() { (cd "$tmp" && GOWORK=off GOFLAGS= go mod download -json "$mod@$1"); }
download "$old" > "$tmp/old.json"
download "$new" > "$tmp/new.json"

# Build the go.mod and go.sum this bump must produce and require an exact match,
# so no other dependency, directive or checksum can change with it.
awk -v m="$mod" -v old="$old" -v new="$new" '
  ($1 == "require" && $2 == m && $3 == old) || ($1 == m && $2 == old) {
    i = index($0, m " " old)
    $0 = substr($0, 1, i + length(m)) new substr($0, i + length(m " " old))
  }
  { print }' "$tmp/old.go.mod" > "$tmp/want.go.mod"
cmp -s "$tmp/want.go.mod" "$tmp/new.go.mod" || reject "go.mod changes more than the mal-check version"

{
  awk -v m="$mod" '$1 != m' "$tmp/old.go.sum"
  jq -r '"\(.Path) \(.Version) \(.Sum)", "\(.Path) \(.Version)/go.mod \(.GoModSum)"' "$tmp/new.json"
} | LC_ALL=C sort > "$tmp/want.go.sum"
LC_ALL=C sort "$tmp/new.go.sum" | cmp -s "$tmp/want.go.sum" - || reject "go.sum changes more than the mal-check checksums"

# Compare the published modules, which is what gets compiled in. A patch
# released by hand may carry code.
old_dir=$(jq -r .Dir "$tmp/old.json")
new_dir=$(jq -r .Dir "$tmp/new.json")
git diff --no-index --no-renames --name-only -z "$old_dir" "$new_dir" > "$tmp/changed" || [ $? -eq 1 ]
code=""
data=0
while IFS= read -r -d '' path; do
  path=${path#"$old_dir"/}
  path=${path#"$new_dir"/}
  case $path in
    pkg/maldb/malicious.json.gz) data=1 ;;
    pkg/maldb/meta.json | .github/* | *.md) ;;
    *) code="$code $path" ;;
  esac
done < "$tmp/changed"
[ -z "$code" ] || reject "mal-check $old to $new changes more than data:$code"
[ "$data" = 1 ] || reject "mal-check $old to $new does not change the database"

echo "mal-check $old to $new is a data-only patch"
