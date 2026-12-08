#!/usr/bin/env bash
# Build the proofs, replay them in the kernel, and check their statements and axioms.
set -euo pipefail
cd "$(dirname "$0")"

# 1. Nothing that skips or weakens checking in the sources.
forbidden='sorry|admit|native_decide|axiom|skipKernelTC|run_cmd|run_elab|run_meta|addDecl|implemented_by|extern|unsafe|debug\.'
if grep -rnwE "$forbidden" CybermeshProofs CybermeshProofs.lean Pins.lean; then
  echo "error: a forbidden construct was found (see above)" >&2
  exit 1
fi

# 2. Build.
lake build

# 3. Replay every module's declarations in the kernel.
for m in CybermeshProofs/*.lean; do
  mod="CybermeshProofs.$(basename "$m" .lean)"
  LEAN_NUM_THREADS=4 lake env leanchecker "$mod"
done

# 4. Statements, definitions and axioms exactly as pinned.
out=$(lake env lean Pins.lean)
if ! diff -u pins.expected <(printf '%s\n' "$out"); then
  echo "error: Pins.lean output differs from pins.expected" >&2
  exit 1
fi

# 5. Independently of the pins: every axiom list is a subset of the standard three.
joined=$(printf '%s\n' "$out" | tr '\n' ' ')
count=$(printf '%s' "$joined" | grep -o "depends on axioms" | wc -l | tr -d ' ')
if [ "$count" -ne 11 ]; then
  echo "error: expected 11 axiom reports, got $count" >&2
  exit 1
fi
bad=$(printf '%s' "$joined" | grep -o 'depends on axioms: \[[^]]*\]' | sed 's/.*\[//; s/\]//' \
  | tr ',' '\n' | tr -d ' ' | grep -vxE 'propext|Classical\.choice|Quot\.sound' || true)
if [ -n "$bad" ]; then
  echo "error: unexpected axioms: $bad" >&2
  exit 1
fi
echo "OK: kernel replay passed; statements, definitions and axioms match pins.expected"
