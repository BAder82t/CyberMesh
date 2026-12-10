#!/usr/bin/env bash
# Runs every TLC configuration and checks it gives the EXPECTED result.
# Usage: TLA2TOOLS=/path/to/tla2tools.jar formal/tla/run.sh [--fast] [CONFIG ...]   (needs Java)
#   --fast   leave out the configurations in SLOW below (CI runs this on pull requests)
#   CONFIG   run only these configurations (names without .cfg), also with --fast
set -u
here="$(cd "$(dirname "$0")" && pwd)"
jar="${TLA2TOOLS:?set TLA2TOOLS to the path of tla2tools.jar}"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
fail=0
fast=0; only=" "
for a in "$@"; do
  case "$a" in --fast) fast=1 ;; -*) echo "unknown option $a" >&2; exit 2 ;; *) only="$only$a " ;; esac
done
# Configurations that took more than 3 minutes of wall time on a 14-core machine: junk_verify_first
# 410 s and catchup_safe 470 s (run alone, idle), startup_both_witness_faults 551 s and
# startup_both_catchup_witness_faults 441 s (both measured while other jobs ran). Every other configuration took
# 172 s or less. Timings are in docs/trust-fabric/formal-model.md, "Checked in CI". The weekly and manual CI
# runs check them; --fast leaves them out.
SLOW=" junk_verify_first catchup_safe startup_both_witness_faults startup_both_catchup_witness_faults "
seen=" "; ran=0
# config:expectation   (pass, or the name of the invariant that must be violated)
for item in safe:pass unauth:NoForgery unauth_overrun:NoOverrun restore:NoAuthReuse \
            restore_pad:NoPadReuse discipline:NoAuthReuse discipline_pad:NoPadReuse reach:NotHealed \
            fresh_safe:pass fresh_reach:NotHealed fresh_discipline:NoAuthReuse \
            instep_discipline:NoAuthReuse instep_discipline_pad:NoPadReuse \
            fresh_instep_discipline:pass fresh_instep_nodiscipline:NoAuthReuse \
            fresh_instep_recovers:NotRecovered \
            startup_none_cold:pass startup_both_cold:NeverSequenced startup_responder_cold:NeverSequenced \
            startup_both_safe:pass startup_responder_safe:pass startup_both_hygiene:NoAuthReuse \
            startup_responder_hygiene:NoAuthReuse startup_both_recovers:NotRecovered \
            startup_both_gaterecv_safe:pass startup_both_gaterecv_cold:NeverSequenced \
            startup_both_gaterecv_recovers:NotRecovered startup_both_keepflag_pad:NoPadReuse \
            startup_both_keepflag_forgery:pass startup_both_loss_auth:NoAuthReuse \
            startup_both_loss_pad:pass startup_both_loss_forgery:NoForgery \
            startup_both_witness_loss:pass startup_both_witness_lease2_loss:pass \
            startup_both_witness_keepflag:pass startup_both_witness_bothrestored:pass \
            startup_both_witness_recovers:NotRecovered \
            junk_consume_first:NoOverrun junk_verify_first:pass catchup_safe:pass \
            catchup_heals:NotCaughtUp startup_both_catchup_safe:pass \
            startup_both_catchup_witness_loss:pass startup_both_catchup_witness_bothrestored:pass \
            startup_both_catchup_loss_pad:pass startup_both_catchup_loss_forgery:NoForgery \
            startup_both_witness_rollback_auth:NoAuthReuse \
            startup_both_witness_faults:pass startup_both_catchup_witness_faults:pass; do
  cfg="${item%%:*}"; want="${item#*:}"
  seen="$seen$cfg "
  [ "$only" = " " ] || case "$only" in *" $cfg "*) ;; *) continue ;; esac
  if [ "$fast" = 1 ] && [ "$only" = " " ]; then case "$SLOW" in *" $cfg "*) continue ;; esac; fi
  out="$work/$cfg.txt"
  (cd "$work" && java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -nowarning -config "$here/$cfg.cfg" \
      -workers auto -metadir "$work/m_$cfg" "$here/TrustFabricResync.tla" >"$out" 2>&1)
  if [ "$want" = pass ]; then
    grep -q "No error has been found" "$out" && r=ok || r=WRONG
  else
    grep -q "Invariant $want is violated" "$out" && r=ok || r=WRONG
  fi
  ran=$((ran + 1))
  states="$(grep -Eo '[0-9,]+ distinct states found' "$out" | tail -n 1)"
  printf '%-16s expect %-12s %s  (%s)\n' "$cfg" "$want" "$r" "${states:-no count}"
  if [ "$r" != ok ]; then fail=1; echo "--- last 40 lines of the TLC output for $cfg ---"; tail -n 40 "$out"; echo "---"; fi
done
# Every .cfg file must be listed above, so that none is left unchecked.
for f in "$here"/*.cfg; do
  n="$(basename "$f" .cfg)"
  case "$seen" in *" $n "*) ;; *) echo "$n.cfg is not listed in run.sh"; fail=1 ;; esac
done
for n in $only $SLOW; do
  case "$seen" in *" $n "*) ;; *) echo "$n is not a configuration listed in run.sh"; fail=1 ;; esac
done
[ "$ran" -gt 0 ] || { echo "no configuration ran"; fail=1; }
echo "ran $ran configuration(s), failures: $fail"
exit $fail
