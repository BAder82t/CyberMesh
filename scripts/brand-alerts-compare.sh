#!/usr/bin/env bash
# Step 4 of docs/design-verified-brand-alerts.md: brand-watch in network mode and standalone
# brand-watch on the same fixed range of a live CT log, compared certificate by certificate.
#   (a) a local CyberMesh network (a coordinator, 5 workers in 4 organisations and one
#       independent verifier at org-b; replication 2, 8 tiles per task) scans the range, and
#       both verifiers confirm the brands (`confirm_brands`); then `brand-watch --records`
#       reads org-b's records, one process per brand;
#   (b) standalone brand-watch scans the same range itself, one process per brand, with the
#       brand table's legitimate domains (`--domain`) and tokens (`--brand-token`). These
#       processes start when the range is read, so they scan little beyond it, and finish
#       before the network starts: worker nodes pause while the machine is busy.
# Every LOOKALIKE alert of (b) in the range should be in (a), except:
#   - names that match only with the hyphens in their labels removed, which the engine (so
#     every worker) does not do: a hyphenated name that no record lists as a match, outside
#     the tiles whose matches were capped;
#   - names matched only through a token that standalone takes from a legitimate domain's
#     label and the pinned table does not list.
# Any other difference, any (a) alert missing from (b), and a standalone-only alert that the
# network's events account for (an unconfirmed match, a capped tile the node scanned itself)
# are failures: the script lists them and exits with status 1. So does a run that did not
# cover the range.
#
#   scripts/brand-alerts-compare.sh [LOG_ID] [TILES] [BRAND...]
#   (default: letsencrypt-willow-2027h1, 256 tiles, coinbase metamask binance facebook amazon apple)
#
# Needs an evidence bundle that pins the live log and its brand table (BRAND_COMPARE_EVIDENCE,
# default eval-data/ct-evidence, as for scripts/ct-cost.sh). Downloads about 1.5 MB per tile
# plus about 0.4 MB per tile and brand for the standalone processes.
# Output: eval-data/brand-compare/ (OUT overrides), summary on stdout and in summary.json.
# COMPARE_ONLY=1 repeats only the comparison on an existing OUT.
# Needs an idle machine: worker nodes pause while the load per CPU is above 4 (the demo's
# max_load_per_cpu), so the script stops at once when it is above 3.
set -euo pipefail
cd "$(dirname "$0")/.."
LOG=${1:-letsencrypt-willow-2027h1}
TILES=${2:-256}
shift $(( $# < 2 ? $# : 2 ))
BRANDS=("$@")
[ ${#BRANDS[@]} -gt 0 ] || BRANDS=(coinbase metamask binance facebook amazon apple)
EVIDENCE=${BRAND_COMPARE_EVIDENCE:-eval-data/ct-evidence}
SOLO_SECS=${BRAND_COMPARE_SOLO_SECS:-120}
OUT=${OUT:-eval-data/brand-compare}
case "$OUT" in ""|/|.|..) echo "refusing OUT=$OUT" >&2; exit 1;; esac
cargo build -q --release -p cybermesh-cli
BIN="$PWD/target/release/cybermesh"
[ -n "${COMPARE_ONLY:-}" ] || rm -rf "$OUT"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
EVIDENCE=$(cd "$EVIDENCE" && pwd)

if [ -z "${COMPARE_ONLY:-}" ]; then
python3 -I -c 'import os, sys; l = os.getloadavg()[0] / os.cpu_count(); print(f"== load per CPU {l:.1f}"); sys.exit(0 if l <= 3 else 1)' \
  || { echo "the machine is busy: worker nodes would pause, so the network would not scan" >&2; exit 1; }
pids=()
cleanup() { for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

# Each brand's legitimate domains and tokens, from the pinned table.
python3 -I - "$EVIDENCE/brands.json" "$OUT" "${BRANDS[@]}" <<'EOF'
import json, sys
table = {b["name"]: b for b in json.load(open(sys.argv[1]))}
for name in sys.argv[3:]:
    b = table.get(name)
    if b is None:
        sys.exit(f"brand {name} is not in the pinned brand table")
    with open(f"{sys.argv[2]}/{name}.domains", "w") as f:
        f.write("\n".join(b["legitimate"]) + "\n")
    with open(f"{sys.argv[2]}/{name}.tokens", "w") as f:
        f.write("\n".join(b["tokens"]) + "\n")
EOF
CONFIRM=$(printf '"%s", ' "${BRANDS[@]}")
CONFIRM="[${CONFIRM%, }]"

FULL=$("$BIN" ct checkpoint --evidence "$EVIDENCE" --log "$LOG" | sed -E 's/.*full_tiles=([0-9]+).*/\1/')
[[ "$FULL" =~ ^[0-9]+$ ]] || { echo "could not read the log's checkpoint" >&2; exit 1; }
FIRST=$(( FULL - TILES ))
[ "$FIRST" -gt 0 ] || { echo "the log has only $FULL full tiles" >&2; exit 1; }
END=$FULL
echo "$FIRST $END" > "$OUT/range"
echo "== $LOG: tiles $FIRST..$END ($TILES tiles, $(( TILES * 256 )) entries), brands: ${BRANDS[*]}"

echo "== (b) standalone brand-watch"
# A few tiles of margin: each process starts that many tiles before the range even if the log
# grew a little since the checkpoint above. Earlier sightings are used to pair a certificate
# with its precertificate; only alerts inside the range are compared.
for brand in "${BRANDS[@]}"; do
  args=()
  while read -r d; do [ -n "$d" ] && args+=(--domain "$d"); done < "$OUT/$brand.domains"
  while read -r t; do [ -n "$t" ] && args+=(--brand-token "$t"); done < "$OUT/$brand.tokens"
  "$BIN" brand-watch "${args[@]}" --log "$LOG" --backfill-tiles $(( TILES + 4 )) --no-own \
    --max-tiles-per-poll 4096 --poll-secs 5 --duration-secs "$SOLO_SECS" --out "$OUT/solo-$brand" \
    > "$OUT/solo-$brand.out" 2> "$OUT/solo-$brand.err" &
  pids+=($!)
done
# Worker nodes pause while the machine is busy (their governor), so the network starts once
# the standalone scans are done. They stop on their own after SOLO_SECS.
wait

echo "== (a) CyberMesh network"
: > "$OUT/no-domains.txt"
"$BIN" demo init --out "$OUT/net" --evidence "$EVIDENCE" --domains "$OUT/no-domains.txt" \
  --base-port 4700 --ct-log "$LOG" --ct-tiles "$TILES" --independent-verifiers 1 > /dev/null
cd "$OUT/net"
sed -i.bak -e "s/^first_tile = 0$/first_tile = $FIRST/" -e 's/^follow = true$/follow = false/' \
  -e '/^poll_secs = /d' -e '/^until_tile = /d' -e 's/^tiles_per_task = 2$/tiles_per_task = 8/' coordinator.toml
need() { grep -q "$1" "$2" || { echo "$2 patch failed: $1" >&2; exit 1; }; }
refuse() { if grep -q "$1" "$2"; then echo "$2 patch failed: $1 already set" >&2; exit 1; fi; }
need "^first_tile = $FIRST$" coordinator.toml
need '^follow = false$' coordinator.toml
need '^tiles_per_task = 8$' coordinator.toml
refuse '^\[ct\.policy\]' coordinator.toml
refuse '^\[ct_policy\]' verifier-org-b.toml
# `[ct]` is the coordinator's last table, so its policy can follow it.
[ "$(grep '^\[' coordinator.toml | tail -1)" = "[ct]" ] || { echo "[ct] is not the last table" >&2; exit 1; }
printf '\n[ct.policy]\nconfirm_brands = %s\n' "$CONFIRM" >> coordinator.toml
printf '\n[ct_policy]\nconfirm_brands = %s\n' "$CONFIRM" >> verifier-org-b.toml
for cfg in coordinator.toml verifier-org-b.toml; do
  "$BIN" doctor --config "$cfg" --offline > "doctor-${cfg%.toml}.txt" 2>&1 || true
  grep -Eq "ok +confirm_brands +.*${#BRANDS[@]} brand\(s\), all in the pinned brand table" "doctor-${cfg%.toml}.txt" \
    || { echo "$cfg: confirm_brands not accepted:" >&2; grep confirm_brands "doctor-${cfg%.toml}.txt" >&2; exit 1; }
done
mkdir -p logs
vpids=()
for cfg in verifier-*.toml; do
  "$BIN" verifier run --config "$cfg" > "logs/${cfg%.toml}-report.json" 2> "logs/${cfg%.toml}.log" &
  vpids+=($!); pids+=($!)
done
wpids=()
for cfg in worker-*.toml; do
  "$BIN" worker run --config "$cfg" > "logs/${cfg%.toml}.json" 2> "logs/${cfg%.toml}.log" &
  wpids+=($!); pids+=($!)
done
T0=$(date +%s)
"$BIN" coordinator run --config coordinator.toml > logs/coordinator-report.json 2> logs/coordinator.log
# A coordinator that issued nothing (no worker came online) leaves the verifiers waiting.
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); sys.exit(0 if r["tasks_issued"] > 0 else 1)' \
  logs/coordinator-report.json || { echo "the coordinator issued no task: see $OUT/net/logs" >&2; exit 1; }
for p in "${vpids[@]}"; do wait "$p"; done
for cfg in worker-*.toml; do
  w=${cfg#worker-}; w=${w%.toml}
  "$BIN" worker stop --control-dir "state/$w/control" > /dev/null
done
for p in "${wpids[@]}"; do wait "$p" || true; done
echo "network: $(( $(date +%s) - T0 )) s"
B=state/verifier-org-b
bpids=()
for brand in "${BRANDS[@]}"; do
  d=$(head -1 "$OUT/$brand.domains")
  "$BIN" brand-watch --domain "$d" --records "$B/records" --records "$B/received-records" \
    --manifest manifest.json --root governance-root.json --evidence evidence \
    --out "$OUT/net-$brand" --poll-secs 2 --duration-secs 60 \
    > "$OUT/net-$brand.out" 2> "$OUT/net-$brand.err" &
  bpids+=($!); pids+=($!)
done
for p in "${bpids[@]}"; do wait "$p"; done
cd "$OUT"
fi

# Every name a worker reported and a verifier accepted, and the capped tiles, in org-b's own
# and received records.
for d in records received-records; do
  (cd "$OUT/net" && "$BIN" ct report --records "state/verifier-org-b/$d" --manifest manifest.json \
    --root governance-root.json --evidence evidence --out "$OUT/report-$d.json" > /dev/null)
done

python3 -I - "$OUT" "$LOG" "$TILES" "${BRANDS[@]}" <<'EOF'
import json, os, sys
out, log, tiles, brands = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4:]
first, end = map(int, open(f"{out}/range").read().split())
lo, hi = first * 256, end * 256

def jl(p):
    rows = []
    for line in open(p):
        try:
            rows.append(json.loads(line))
        except ValueError:
            pass
    return rows

reports = [json.load(open(f"{out}/report-{d}.json")) for d in ["records", "received-records"]]
matched = {i["name"] for r in reports for items in r["brands"].values() for i in items}
capped = {t for r in reports for (l, t) in r["coverage"]["truncated_tiles"] if l == log}
coord = json.load(open(f"{out}/net/logs/coordinator-report.json"))
vers = [json.load(open(os.path.join(f"{out}/net/logs", p)))
        for p in os.listdir(f"{out}/net/logs") if p.startswith("verifier-") and p.endswith("-report.json")]
problems = []
if coord.get("ct_tiles_verified") != tiles:
    problems.append(f"the network verified {coord.get('ct_tiles_verified')} of {tiles} tiles")

summary = {
    "log": log, "first_tile": first, "end_tile": end,
    "network": {k: coord.get(k) for k in ["tasks_issued", "verified", "disputed", "insufficient", "faults",
                                           "ct_tiles_verified", "ct_matches", "ct_tiles_rescanned", "ct_http_bytes"]},
    "independent_verifiers": [{k: v.get(k) for k in ["operator", "verified", "insufficient", "faults", "ct_http_bytes"]}
                              for v in vers],
    "capped_tiles": sorted(capped),
    "brands": {},
}
both_operators = 0
totals = [0, 0]
for b in brands:
    tokens = [t for t in open(f"{out}/{b}.tokens").read().split() if t]
    domains = [d for d in open(f"{out}/{b}.domains").read().split() if d]
    extra = sorted({d.split(".")[0].replace("-", "") for d in domains} - set(tokens))
    state = json.load(open(f"{out}/solo-{b}/state/{log}.json"))
    if state["next"] < end:
        problems.append(f"{b}: standalone stopped at tile {state['next']}, before {end}")
    # Standalone keeps the first sighting of a certificate, which may lie just before the range.
    solo_all = {a["cert_key"]: a for a in jl(f"{out}/solo-{b}/alerts.jsonl")
                if a["kind"] == "lookalike" and a["index"] < hi}
    solo = {k: a for k, a in solo_all.items() if a["index"] >= lo}
    net = {a["cert_key"]: a for a in jl(f"{out}/net-{b}/alerts.jsonl")
           if a["kind"] == "lookalike" and lo <= a["index"] < hi}
    totals[0] += len(solo)
    totals[1] += len(net)
    both_operators += sum(1 for a in net.values() if len(a.get("confirmed_by") or []) >= 2)
    events = [e["kind"] + ": " + e["detail"] for e in jl(f"{out}/net-{b}/events.jsonl")]

    def why(a):
        i, t, names = a["index"], a["index"] // 256, a["lookalike_names"]
        # Network mode's own events for this entry or tile: it saw the match and did not alert.
        for e in events:
            if e.startswith(("not_confirmed: entry %d:" % i, "match_not_in_log: entry %d:" % i)):
                return "failure: " + e.split(":")[0]
            if e.startswith("truncated_tile: data tile %d:" % t):
                return "failure: capped tile scanned by the node"
        # The engine does not flag the name as written (no worker reported it, and the tile's
        # matches were not capped); only standalone's check with the hyphens removed does.
        if t not in capped and all(
            n not in matched and any("-" in l for l in n.split(".") if not l.startswith("xn--"))
            for n in names
        ):
            return "hyphen-split"
        if extra and all(not any(x in n for x in tokens) and any(x in n for x in extra) for n in names):
            return "token from a legitimate domain"
        return "unexplained"

    solo_only = [dict(index=a["index"], names=a["lookalike_names"], why=why(a))
                 for k, a in sorted(solo.items(), key=lambda x: x[1]["index"]) if k not in net]
    net_only = [dict(index=a["index"], names=a["lookalike_names"],
                     confirmed_by=[c["operator"] for c in a.get("confirmed_by") or []])
                for k, a in sorted(net.items(), key=lambda x: x[1]["index"]) if k not in solo_all]
    counts = {}
    for d in solo_only:
        counts[d["why"]] = counts.get(d["why"], 0) + 1
        if d["why"] == "unexplained" or d["why"].startswith("failure"):
            problems.append(f"{b}: standalone only ({d['why']}): entry {d['index']} {d['names']}")
    for d in net_only:
        problems.append(f"{b}: network only: entry {d['index']} {d['names']} confirmed by {d['confirmed_by']}")
    summary["brands"][b] = {
        "standalone_scanned_to_tile": state["next"],
        "standalone": len(solo), "network": len(net), "both": len(set(solo) & set(net)),
        "standalone_only": counts, "network_only": len(net_only),
        "standalone_only_detail": solo_only, "network_only_detail": net_only,
        "network_events": sorted({e.split(":")[0] for e in events}),
        "extra_standalone_tokens": extra,
    }
    print(f"{b}: standalone {len(solo)}, network {len(net)}, both {len(set(solo) & set(net))}; "
          f"standalone only {counts or 0}; network only {len(net_only)}")
    for d in solo_only:
        if d["why"] != "unexplained" and not d["why"].startswith("failure"):
            print(f"    standalone only ({d['why']}): entry {d['index']} {d['names']}")
if totals[0] == 0 or totals[1] == 0:
    problems.append(f"no alerts to compare (standalone {totals[0]}, network {totals[1]})")
if both_operators == 0:
    problems.append("no network alert was confirmed by two verifier operators")
summary["problems"] = problems
json.dump(summary, open(f"{out}/summary.json", "w"), indent=2)
print(f"network: {summary['network']}")
print(f"capped tiles: {summary['capped_tiles']}")
for p in problems:
    print(f"PROBLEM: {p}")
print(f"problems: {len(problems)}")
sys.exit(1 if problems else 0)
EOF
