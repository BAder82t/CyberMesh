#!/usr/bin/env bash
# Build Transport.spthy from gen.py and lemmas.spthy, then the passes that add, from each rule's
# state before and after, the cursor step actions, the per-cursor facts, InSession, and the RESTORE,
# MUT_* and TRIM_* switches. Usage: gen/build.sh [OUT] (default: Transport.spthy next to gen/).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/../Transport.spthy}"
python3 "$here/gen.py" "$out" "$here/lemmas.spthy"
python3 "$here/addsteps.py" "$out" > /dev/null
python3 "$here/addcursors.py" "$out" > /dev/null
python3 "$here/addsid.py" "$out" > /dev/null
python3 "$here/addswitches.py" "$out" > /dev/null
