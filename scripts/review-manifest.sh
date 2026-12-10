#!/usr/bin/env bash
# The manifest of the outside review of the Trust Fabric (docs/trust-fabric/review.md, section 2): the
# SHA-256 of every file in the review's scope, read from a commit's objects, not from the working tree.
#
# Usage: scripts/review-manifest.sh COMMIT             print the manifest of COMMIT
#        scripts/review-manifest.sh --check MANIFEST   rebuild the manifest of the commit that MANIFEST
#                                                      names and compare (exit status 1 on a difference)
# Run the copy of this script that is in the target commit: the scope below is part of what it pins.
set -euo pipefail

# The scope, as an explicit list. Every entry must exist at the commit.
SCOPE=(
  Cargo.toml
  Cargo.lock
  rust-toolchain.toml
  SECURITY.md
  .github/workflows/ci.yml
  .github/workflows/kani.yml
  .github/workflows/lean.yml
  .github/workflows/tamarin.yml
  .github/workflows/tla.yml
  crates/cybermesh-entropy
  crates/cybermesh-transport
  crates/cybermesh-trust
  docs/trust-fabric
  formal
  scripts/review-manifest.sh
)
# SHA-256 of no bytes: refused, because it means that nothing was read. An empty file in the scope is
# refused too, so a file such as an empty .gitkeep must stay out of it.
EMPTY=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

die() { echo "review-manifest: $*" >&2; exit 2; }

if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha() { shasum -a 256 | cut -d' ' -f1; }
else
  die "needs sha256sum or shasum"
fi

manifest() {
  local commit tree want entry meta path mode type digest lines n=0 body=""
  commit="$(git rev-parse --verify --quiet "${1}^{commit}")" || die "not a commit: ${1}"
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || die "not a 40-character commit id: ${commit}"
  tree="$(git rev-parse --verify "${commit}^{tree}")"
  git cat-file -e "$tree" || die "tree ${tree} is missing"
  for s in "${SCOPE[@]}"; do
    git cat-file -e "${commit}:${s}" 2>/dev/null || die "scope entry missing at ${commit}: ${s}"
  done
  want="$(git ls-tree -r -z "$commit" -- "${SCOPE[@]}" | tr -cd '\0' | wc -c | tr -d ' ')"
  [ "$want" -gt 0 ] || die "no files in scope"
  while IFS= read -r -d '' entry; do
    meta="${entry%%$'\t'*}"
    path="${entry#*$'\t'}"
    read -r mode type _ <<<"$meta"
    [ "$type" = blob ] || die "not a file (${type}): ${path}"
    [ "$mode" != 120000 ] || die "a symbolic link: ${path}"
    case "$path" in *$'\n'*) die "a path with a newline: ${path}" ;; esac
    digest="$(git cat-file blob "${commit}:${path}" | sha)"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "no digest for ${path}"
    [ "$digest" != "$EMPTY" ] || die "empty content for ${path}: refused (an empty file, or nothing was read)"
    body+="${digest}  ${path}"$'\n'
    n=$((n + 1))
  done < <(git ls-tree -r -z "$commit" -- "${SCOPE[@]}")
  [ "$n" -eq "$want" ] || die "read ${n} files of ${want}"
  lines="$(printf '%s' "$body" | wc -l | tr -d ' ')"
  [ "$lines" -eq "$n" ] || die "wrote ${lines} lines for ${n} files"
  printf '# CyberMesh Trust Fabric outside review manifest (docs/trust-fabric/review.md)\n'
  printf '# commit %s\n# tree %s\n# files %s\n' "$commit" "$tree" "$n"
  printf '%s' "$body"
}

usage="usage: $0 COMMIT | $0 --check MANIFEST"

case "${1:-}" in
  -h | --help)
    echo "$usage"
    ;;
  --check)
    [ "$#" -eq 2 ] || die "usage: $0 --check MANIFEST"
    [ -f "$2" ] || die "no such file: ${2}"
    commit="$(sed -n 's/^# commit \([0-9a-f]\{40\}\)$/\1/p' "$2")"
    [ -n "$commit" ] || die "no '# commit' line in ${2}"
    built="$(manifest "$commit")"
    if diff <(printf '%s\n' "$built") "$2"; then
      echo "the manifest matches commit ${commit}"
    else
      echo "the manifest differs from commit ${commit}" >&2
      exit 1
    fi
    ;;
  "" | -*) die "$usage" ;;
  *)
    [ "$#" -eq 1 ] || die "usage: $0 COMMIT"
    manifest "$1"
    ;;
esac
