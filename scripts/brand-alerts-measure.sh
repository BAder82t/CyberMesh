#!/usr/bin/env bash
# Step 5 of docs/design-verified-brand-alerts.md: what brand-watch in network mode costs and how
# fast its alerts come, on a live CT log followed for a while.
#   A local CyberMesh network (a coordinator, 5 workers in 4 organisations and one independent
#   verifier at org-b; replication 2, 8 tiles per task, the coordinator's default 60 s poll)
#   follows the log from its current end, and both verifiers confirm the brands
#   (`confirm_brands`). Worker CPU budgets go from the demo's 1 % to WORKER_CPU (default 3 %)
#   so that five workers keep up with the log. Workers pause while the machine's load per CPU
#   is above WORKER_MAX_LOAD (default 4.0, the demo's); raising it makes them run on a busy
#   machine, which slows them and so the alerts. The script stops at once when the load per
#   CPU is above WORKER_MAX_LOAD - 1, since the network would then fall behind the log.
#   Meanwhile `brand-watch --records` runs for each brand on org-b's records, as a subscriber
#   at org-b would.
# After DURATION_SECS everything stops and the script reports:
#   - per brand: alerts, the tiles they were in and how many of those tiles per hour the
#     verifiers re-scanned to confirm them, the time from the log's timestamp to the alert
#     (median, 90th percentile, maximum), and unconfirmed matches;
#   - for the network: tiles verified and re-scanned per hour, capped tiles per 1,000 tiles,
#     gaps, the lag behind the log at the end, and downloads by role;
#   - what the subscriber downloads per day: its verifier plus one brand-watch process.
#
#   scripts/brand-alerts-measure.sh [LOG_ID] [DURATION_SECS] [BRAND...]
#   (default: letsencrypt-willow-2027h1, 7200 s, paypal coinbase binance amazon apple facebook)
#
# Needs an evidence bundle that pins the live log and its brand table (BRAND_MEASURE_EVIDENCE,
# default eval-data/ct-evidence, as for scripts/ct-cost.sh). Willow 2027h1 grew by about 2,900
# tiles an hour on 2026-12-11, and a 2-hour run with the six default brands downloaded about
# 4.7 GB an hour: the workers' two scans of every tile, the verifiers' re-scans and the
# brand-watch processes.
# Output: eval-data/brand-measure/ (OUT overrides), summary on stdout and in summary.json.
set -euo pipefail
cd "$(dirname "$0")/.."
LOG=${1:-letsencrypt-willow-2027h1}
DURATION=${2:-7200}
shift $(( $# < 2 ? $# : 2 ))
BRANDS=("$@")
[ ${#BRANDS[@]} -gt 0 ] || BRANDS=(paypal coinbase binance amazon apple facebook)
EVIDENCE=${BRAND_MEASURE_EVIDENCE:-eval-data/ct-evidence}
WORKER_CPU=${WORKER_CPU:-3.0}
WORKER_MAX_LOAD=${WORKER_MAX_LOAD:-4.0}
OUT=${OUT:-eval-data/brand-measure}
case "$OUT" in ""|/|.|..) echo "refusing OUT=$OUT" >&2; exit 1;; esac
[[ "$DURATION" =~ ^[0-9]+$ ]] && [ "$DURATION" -ge 120 ] || { echo "DURATION_SECS must be at least 120" >&2; exit 1; }
cargo build -q --release -p cybermesh-cli
BIN="$PWD/target/release/cybermesh"
rm -rf "$OUT"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
EVIDENCE=$(cd "$EVIDENCE" && pwd)

pids=()
cleanup() { for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

python3 -I - "$EVIDENCE/brands.json" "$OUT" "${BRANDS[@]}" <<'EOF'
import json, sys
table = {b["name"]: b for b in json.load(open(sys.argv[1]))}
for name in sys.argv[3:]:
    b = table.get(name)
    if b is None:
        sys.exit(f"brand {name} is not in the pinned brand table")
    with open(f"{sys.argv[2]}/{name}.domain", "w") as f:
        f.write(b["legitimate"][0] + "\n")
EOF
CONFIRM=$(printf '"%s", ' "${BRANDS[@]}")
CONFIRM="[${CONFIRM%, }]"

checkpoint() {
  "$BIN" ct checkpoint --evidence "$EVIDENCE" --log "$LOG" | sed -E 's/.*full_tiles=([0-9]+).*/\1/'
}
FIRST=$(checkpoint)
[[ "$FIRST" =~ ^[0-9]+$ ]] || { echo "could not read the log's checkpoint" >&2; exit 1; }
echo "== $LOG from tile $FIRST for $DURATION s, brands: ${BRANDS[*]}"
echo "== load averages at the start: $(uptime | sed -E 's/.*load averages?: //') ($(sysctl -n hw.ncpu 2>/dev/null || nproc) CPUs)"
python3 -I -c 'import os, sys; l = os.getloadavg()[0] / os.cpu_count(); sys.exit(0 if l <= float(sys.argv[1]) - 1 else 1)' "$WORKER_MAX_LOAD" \
  || { echo "the machine is busy: worker nodes pause above $WORKER_MAX_LOAD per CPU, so the network would fall behind the log" >&2; exit 1; }

: > "$OUT/no-domains.txt"
"$BIN" demo init --out "$OUT/net" --evidence "$EVIDENCE" --domains "$OUT/no-domains.txt" \
  --base-port 4800 --ct-log "$LOG" --ct-tiles 8 --independent-verifiers 1 > /dev/null
cd "$OUT/net"
need() { grep -q "$1" "$2" || { echo "$2 patch failed: $1" >&2; exit 1; }; }
refuse() { if grep -q "$1" "$2"; then echo "$2 patch failed: $1 still set" >&2; exit 1; fi; }
# Follow the log from its current end, with the production poll interval and task size.
sed -i.bak -e "s/^first_tile = 0$/first_tile = $FIRST/" -e '/^poll_secs = /d' -e '/^until_tile = /d' \
  -e 's/^tiles_per_task = 2$/tiles_per_task = 8/' coordinator.toml
need "^first_tile = $FIRST$" coordinator.toml
need '^follow = true$' coordinator.toml
need '^tiles_per_task = 8$' coordinator.toml
refuse '^poll_secs = ' coordinator.toml
refuse '^until_tile = ' coordinator.toml
refuse '^\[ct\.policy\]' coordinator.toml
[ "$(grep '^\[' coordinator.toml | tail -1)" = "[ct]" ] || { echo "[ct] is not the last table" >&2; exit 1; }
printf '\n[ct.policy]\nconfirm_brands = %s\n' "$CONFIRM" >> coordinator.toml
# The verifier runs until stopped, not until it is idle.
sed -i.bak -e '/^idle_exit_secs = /d' verifier-org-b.toml
refuse '^idle_exit_secs = ' verifier-org-b.toml
refuse '^\[ct_policy\]' verifier-org-b.toml
printf '\n[ct_policy]\nconfirm_brands = %s\n' "$CONFIRM" >> verifier-org-b.toml
for cfg in worker-*.toml; do
  sed -i.bak -e "s/^cpu_percent = 1.0$/cpu_percent = $WORKER_CPU/" \
    -e "s/^max_load_per_cpu = 4.0$/max_load_per_cpu = $WORKER_MAX_LOAD/" "$cfg"
  need "^cpu_percent = $WORKER_CPU$" "$cfg"
  need "^max_load_per_cpu = $WORKER_MAX_LOAD$" "$cfg"
done
for cfg in coordinator.toml verifier-org-b.toml; do
  "$BIN" doctor --config "$cfg" --offline > "doctor-${cfg%.toml}.txt" 2>&1 || true
  grep -Eq "ok +confirm_brands +.*${#BRANDS[@]} brand\(s\), all in the pinned brand table" "doctor-${cfg%.toml}.txt" \
    || { echo "$cfg: confirm_brands not accepted:" >&2; grep confirm_brands "doctor-${cfg%.toml}.txt" >&2; exit 1; }
done

mkdir -p logs
"$BIN" verifier run --config verifier-org-b.toml > logs/verifier-org-b-report.json 2> logs/verifier-org-b.log &
vpid=$!; pids+=("$vpid")
wpids=()
for cfg in worker-*.toml; do
  "$BIN" worker run --config "$cfg" > "logs/${cfg%.toml}.json" 2> "logs/${cfg%.toml}.log" &
  wpids+=($!); pids+=($!)
done
date +%s > "$OUT/start"
"$BIN" coordinator run --config coordinator.toml > logs/coordinator-report.json 2> logs/coordinator.log &
cpid=$!; pids+=("$cpid")

B=state/verifier-org-b
for _ in $(seq 60); do [ -d "$B/received-records" ] && [ -d "$B/records" ] && break; sleep 1; done
bpids=()
for brand in "${BRANDS[@]}"; do
  "$BIN" brand-watch --domain "$(cat "$OUT/$brand.domain")" --records "$B/records" \
    --records "$B/received-records" --manifest manifest.json --root governance-root.json \
    --evidence evidence --out "$OUT/net-$brand" \
    > "$OUT/net-$brand.out" 2> "$OUT/net-$brand.err" &
  bpids+=($!); pids+=($!)
done

sleep "$DURATION"
date +%s > "$OUT/end"
kill -TERM "$cpid" 2>/dev/null || true
wait "$cpid" || true
# The log's end when the coordinator stopped, for the lag at the end.
END_FULL=$(checkpoint)
echo "$FIRST $END_FULL" > "$OUT/range"
# Let the last records reach org-b and the brand-watch processes poll once more.
sleep 75
kill -TERM "$vpid" 2>/dev/null || true
wait "$vpid" || true
for cfg in worker-*.toml; do
  w=${cfg#worker-}; w=${w%.toml}
  "$BIN" worker stop --control-dir "state/$w/control" > /dev/null || true
done
for p in "${wpids[@]}"; do wait "$p" || true; done
for cfg in worker-*.toml; do
  w=${cfg#worker-}; w=${w%.toml}
  "$BIN" worker status --state-dir "state/$w" > "logs/status-$w.json" || echo "worker status failed for $w" >&2
done
# A brand-watch process that ended before it was stopped would show zeros, not an error.
: > "$OUT/died"
for i in "${!bpids[@]}"; do kill -0 "${bpids[$i]}" 2>/dev/null || echo "${BRANDS[$i]}" >> "$OUT/died"; done
for p in "${bpids[@]}"; do kill -TERM "$p" 2>/dev/null || true; done
for p in "${bpids[@]}"; do wait "$p" || true; done
for d in records received-records; do
  "$BIN" ct report --records "$B/$d" --manifest manifest.json --root governance-root.json \
    --evidence evidence --out "$OUT/report-$d.json" > /dev/null || echo "ct report failed for $d" >&2
done
cd "$OUT"

python3 -I - "$OUT" "$LOG" "${BRANDS[@]}" <<'EOF'
import json, os, statistics, sys
out, log, brands = sys.argv[1], sys.argv[2], sys.argv[3:]
start, end = int(open(f"{out}/start").read()), int(open(f"{out}/end").read())
first, end_full = map(int, open(f"{out}/range").read().split())
hours = (end - start) / 3600

def jl(p):
    rows = []
    if os.path.exists(p):
        for line in open(p):
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    return rows

problems = []

def load(p):
    try:
        return json.load(open(p))
    except (OSError, ValueError) as e:
        problems.append(f"{p} not read: {e}")
        return None

logs = f"{out}/net/logs"
coord = load(f"{logs}/coordinator-report.json") or {}
ver = load(f"{logs}/verifier-org-b-report.json") or {}
workers = [w for w in (load(f"{logs}/{p}") for p in sorted(os.listdir(logs)) if p.startswith("status-")) if w]
reports = [r for r in (load(f"{out}/report-{d}.json") for d in ["records", "received-records"]) if r]
capped = {t for r in reports for (l, t) in r["coverage"]["truncated_tiles"] if l == log}
gaps = [g for r in reports for g in r["coverage"]["gaps"]]
tiles = coord.get("ct_tiles_verified") or 0
if tiles == 0:
    problems.append("the network verified no tile")
for b in open(f"{out}/died").read().split():
    problems.append(f"brand-watch for {b} ended before it was stopped (see net-{b}.err)")

def pct(v, q):
    v = sorted(v)
    return v[min(len(v) - 1, int(q * len(v)))] if v else None

per_day = lambda b: round(b * 24 / hours / 1e9, 2) if hours else None
net = {
    "hours": round(hours, 2),
    "tiles_verified": tiles,
    "tiles_verified_per_hour": round(tiles / hours),
    "tiles_rescanned_by_coordinator": coord.get("ct_tiles_rescanned"),
    "tasks": {k: coord.get(k) for k in ["tasks_issued", "verified", "disputed", "insufficient", "faults"]},
    "capped_tiles": len(capped),
    "capped_per_1000_tiles": round(1000 * len(capped) / tiles, 2) if tiles else None,
    "gaps": gaps,
    "lag_tiles_at_end": end_full - (coord.get("ct_next_tile") or first),
    "gb_per_day": {
        "coordinator": per_day(coord.get("ct_http_bytes", 0)),
        "independent_verifier": per_day(ver.get("ct_http_bytes", 0)),
        "workers": per_day(sum(w.get("ct_http_bytes", 0) for w in workers)),
    },
}
summary = {"log": log, "first_tile": first, "network": net, "brands": {}}
for b in brands:
    alerts = jl(f"{out}/net-{b}/alerts.jsonl")
    events = jl(f"{out}/net-{b}/events.jsonl")
    stats = jl(f"{out}/net-{b}/stats.jsonl")
    if not stats:
        problems.append(f"brand-watch for {b} wrote no stats line")
    late =[(a["seen_ms"] - a["logged_ms"]) / 1000 for a in alerts]
    confirmed = [a for a in alerts if a.get("confirmed_by")]
    bw_bytes = stats[-1]["ct_http_bytes"] if stats else 0
    kinds = {}
    for e in events:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
    summary["brands"][b] = {
        "alerts": len(alerts),
        "alerts_per_hour": round(len(alerts) / hours, 1),
        "from_capped_tiles": len(alerts) - len(confirmed),
        "confirmed_tiles_per_hour": round(len({a["index"] // 256 for a in confirmed}) / hours, 1),
        "seconds_from_log_to_alert": {"median": pct(late, 0.5), "p90": pct(late, 0.9), "max": max(late) if late else None},
        "events": kinds,
        "brand_watch_gb_per_day": per_day(bw_bytes),
        "subscriber_gb_per_day": per_day(ver.get("ct_http_bytes", 0) + bw_bytes),
        "brand_watch_tiles_downloaded": stats[-1]["tiles_downloaded"] if stats else 0,
    }
summary["problems"] = problems
json.dump(summary, open(f"{out}/summary.json", "w"), indent=2)
print(f"network over {net['hours']} h: {net['tiles_verified']} tiles verified ({net['tiles_verified_per_hour']}/h), "
      f"{net['tiles_rescanned_by_coordinator']} re-scanned by the coordinator, tasks {net['tasks']}, "
      f"{net['capped_tiles']} capped tiles ({net['capped_per_1000_tiles']} per 1,000), {len(gaps)} gaps, "
      f"lag at the end {net['lag_tiles_at_end']} tiles")
print(f"downloads, GB per day: {net['gb_per_day']}")
for b, d in summary["brands"].items():
    s = d["seconds_from_log_to_alert"]
    print(f"{b}: {d['alerts']} alerts ({d['alerts_per_hour']}/h, {d['from_capped_tiles']} from capped tiles), "
          f"{d['confirmed_tiles_per_hour']} confirmed tiles/h, log to alert median {s['median']} s, "
          f"p90 {s['p90']} s, max {s['max']} s; subscriber {d['subscriber_gb_per_day']} GB/day "
          f"(brand-watch {d['brand_watch_gb_per_day']}); events {d['events']}")
for p in problems:
    print(f"PROBLEM: {p}")
sys.exit(1 if problems else 0)
EOF
