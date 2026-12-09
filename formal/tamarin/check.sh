#!/usr/bin/env bash
# Run the Tamarin model of the transport and check that every result is the expected one:
# expected.txt (or the file given as the argument) lists, for each configuration, a lemma (or * for all of them, with their number) and
# its expected outcome. Tamarin, Maude and python3 (for Transport.oracle) must be on PATH.
set -euo pipefail
cd "$(dirname "$0")"

want_tamarin='1.12.0'
want_maude='3.5.1'
heap="${TAMARIN_HEAP:-6G}"
limit="${TAMARIN_TIMEOUT:-1800}"

version=$(tamarin-prover --version 2>/dev/null || true)
case "$version" in
  *"tamarin-prover ${want_tamarin},"*) ;;
  *) echo "error: needs tamarin-prover ${want_tamarin}" >&2; exit 1 ;;
esac
[ "$(maude --version)" = "${want_maude}" ] || { echo "error: needs Maude ${want_maude}" >&2; exit 1; }

# Every run's output is kept in TAMARIN_LOG_DIR (CI uploads it), or in a temporary directory.
if [ -n "${TAMARIN_LOG_DIR:-}" ]; then
  log="$TAMARIN_LOG_DIR"; mkdir -p "$log"
else
  log=$(mktemp -d); trap 'rm -rf "$log"' EXIT
fi
fail=0

# One Tamarin run per configuration and lemma set; prints the path of its output. A lemma set of
# "all" proves every lemma in order, so each reuse lemma is proved before a later proof relies on it.
# A configuration is base, or switches joined by commas (RESTORE,TRIM_LOST_HELLO).
run() {
  local flag="$1" lemmas="$2" out="$log/${1:-base}.${2//[^A-Za-z0-9_]/_}" f
  local args=(+RTS "-M${heap}" -RTS --derivcheck-timeout=0 -c=30)
  for f in ${flag//,/ }; do args+=("-D=${f}"); done
  if [ "$lemmas" = all ]; then args+=(--prove); else args+=("--prove=${lemmas}"); fi
  # SIGTERM does not always stop Tamarin; KILL does.
  timeout -s KILL "$limit" tamarin-prover "${args[@]}" Transport.spthy > "$out" 2>&1 || true
  echo "$out"
}

# A result is only trusted from a wellformed theory.
wellformed() {
  # Tamarin prints "All wellformedness checks were successful" otherwise.
  if grep -qE 'wellformedness checks? failed' "$1"; then
    echo "error: wellformedness warnings in configuration '${2:-base}'" >&2
    fail=1
  fi
}

# The lemmas of a configuration, in file order, each with its attributes.
lemmas_of() {
  local args=(--derivcheck-timeout=0 -c=30) f
  for f in ${1//,/ }; do args+=("-D=${f}"); done
  tamarin-prover "${args[@]}" Transport.spthy 2>/dev/null | sed -nE 's/^lemma ([A-Za-z0-9_]+)(.*):$/\1 \2/p'
}

while read -r flag lemma want count; do
  case "$flag" in ''|'#'*) continue ;; esac
  [ "$flag" = base ] && flag=''
  if [ "$lemma" = '*' ]; then
    # Every lemma of the configuration, each in its own run. A proof assumes only the lemmas above
    # it, and each of those is proved in its own run, so in file order every lemma holds.
    names=$(lemmas_of "$flag" | cut -d' ' -f1)
    total=0 good=0
    for name in $names; do
      out=$(run "$flag" "$name")
      wellformed "$out" "$flag"
      total=$((total + 1))
      if grep -qE "^  ${name} \((all-traces|exists-trace)\): verified" "$out"; then
        good=$((good + 1))
      else
        echo "error: ${flag:-base}: ${name} not verified" >&2
        fail=1
      fi
    done
    if [ "$total" -ne "${count:-0}" ]; then
      echo "error: ${flag:-base}: ${total} lemmas, expected ${count:-?}" >&2
      fail=1
    else
      echo "ok: ${flag:-base}: ${good} of ${total} lemmas verified"
    fi
  else
    # A lemma checked on its own must come before every reuse lemma of its configuration: a reuse
    # lemma that is false there (a restore, a mutation) would be assumed and could hide the trace.
    first_reuse=$(lemmas_of "$flag" | grep -nE ' \[[^]]*reuse' | head -1 | cut -d: -f1 || true)
    at=$(lemmas_of "$flag" | grep -n "^${lemma} " | cut -d: -f1 || true)
    if [ -z "$at" ] || { [ -n "$first_reuse" ] && [ "$at" -gt "$first_reuse" ]; }; then
      echo "error: ${flag:-base}: ${lemma} missing or after a reuse lemma" >&2
      fail=1
      continue
    fi
    out=$(run "$flag" "$lemma")
    wellformed "$out" "$flag"
    got=$(grep -E "^  ${lemma} \(" "$out" | sed -E 's/.*\): ([a-z]+).*/\1/' | head -1 || true)
    if [ "$got" = "$want" ]; then
      echo "ok: ${flag:-base}: ${lemma} ${got}"
    else
      echo "error: ${flag:-base}: ${lemma}: expected ${want}, got '${got:-no result}'" >&2
      fail=1
    fi
  fi
done < "${1:-expected.txt}"

exit "$fail"
