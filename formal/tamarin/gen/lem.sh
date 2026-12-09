#!/bin/bash
# Development helper: prove one lemma and print a one-line result.
# Usage, from formal/tamarin: gen/lem.sh FILE LEMMA SECONDS HEAP [-D=SWITCH ...]
# The full output goes to ${TAMARIN_LEM_OUT:-${TMPDIR:-/tmp}/tamarin-lem}.
f=$1; lem=$2; t=$3; h=$4; shift 4
out="${TAMARIN_LEM_OUT:-${TMPDIR:-/tmp}/tamarin-lem}"
mkdir -p "$out"
log="$out/$(basename "$f" .spthy).$lem$(printf '%s' "$*" | tr -c 'A-Za-z0-9' '_').log"
start=$(date +%s)
# SIGTERM does not always stop Tamarin; KILL does.
timeout -s KILL "$t" tamarin-prover +RTS "-M$h" -RTS --prove="$lem" --derivcheck-timeout=0 -c=30 "$@" "$f" > "$log" 2>&1
rc=$?
res=$(grep -E "^  $lem \(" "$log" | head -1 | sed 's/^ *//')
[ -z "$res" ] && res="no result (exit $rc$(grep -q 'heap size' "$log" && echo ', heap'))"
echo "$lem $*: $res [$(( $(date +%s) - start ))s]"
