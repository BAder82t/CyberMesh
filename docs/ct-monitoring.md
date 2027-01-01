# Certificate Transparency monitoring (`ct-shard-scan`)

Phishing sites almost always need a TLS certificate. Every publicly trusted certificate is
recorded in public Certificate Transparency (CT) logs before browsers accept it. Scanning
newly logged certificates for names that look like a protected brand (`paypa1-…`,
`xn--pypal-4ve.com`, …) gives security teams an early signal, often before the site is live.

CyberMesh splits this work across organisations. Workers scan distinct shards of public CT
logs, and the network verifies their work without redoing all of it. The verified results
feed an **investigation report** for brand owners and security teams. Publishing CT findings
as browser warnings is possible but **off by default** (see §5).

## 1. Task

A `ct-shard-scan` task (payload type `application/vnd.cybermesh.ct-task+json;v=1`) contains:

- a log id from the pinned **`ct-logs`** evidence;
- a range of 1–16 consecutive **full** data tiles of the log (256 entries per tile);
- the usual issuer signature, assignees, deadlines, engine version and evidence pins.

The worker:

1. fetches each data tile (`<monitoring prefix>/tile/data/<N>`, C2SP `static-ct-api`) **only** from the monitoring URL in the pinned evidence;
2. parses each `TileLeaf`, requires its `leaf_index` extension to equal the entry's position, and computes the RFC 6962 leaf hash `SHA-256(0x00 ‖ 0x00 ‖ 0x00 ‖ TimestampedEntry)`;
3. extracts SAN `dNSName`s and subject CNs from certificates and precertificate TBSCertificates (`x509-parser`), then lowercases them, removes `*.` and normalises them;
4. runs the deterministic engine on every name and keeps names with a **brand signal** (`brand-impersonation`, `brand-lookalike`, `idn-homograph`);
5. reports per tile, signed (`application/vnd.cybermesh.ct-result+json;v=1`):
   - the **Merkle root of the 256 leaf hashes**;
   - the number of names and a **digest of every (entry index, name) pair**, so a worker cannot skip parsing tiles that have no matches;
   - the matches, sorted by (entry index, name).

Outputs are deterministic, so honest workers scanning the same shard produce byte-identical results.

**Caps.** At most 8,192 names per tile, 4 matches per certificate and 16 matches per tile. When a cap applies, matches are kept by priority (highest risk first), so a certificate full of decoy brand names cannot push a strong lookalike out. The tile is then marked `truncated`, and `cybermesh ct report` lists it as incomplete. With these caps the largest possible result (16 tiles, all saturated with 253-character names) is 181,928 bytes, inside the 256 KiB message limit (`worst_case_result_fits_the_envelope_limit`).

## 2. Safety and consent

- **Opt-in.** A worker accepts CT tasks only if its operator sets `ct_scanning = true`. Workers advertise the capability in their signed heartbeats, and the coordinator assigns CT shards only to workers that advertise it.
- **Pinned egress only.** Tasks never contain URLs. The only reachable endpoints are the `checkpoint` and `tile/...` paths (for a classic log, the four `ct/v1/` read calls) under monitoring prefixes listed in the governance-pinned `ct-logs` evidence.
  - Prefixes must be HTTPS. Plain HTTP is allowed for loopback, for tests and demos only.
  - Requests never follow redirects, and only HTTP 200 responses are used.
  - Responses are capped at 16 MiB after decompression, and requests time out after 30 s. Hash tiles must have exactly the expected length.
  - Operators can restrict outbound traffic to those log hosts at their firewall.
- **No contact with lookalike domains.** Workers download public log data. They never resolve or contact the names they find.
- **Budgets.** CT downloads have their own budget (`ct_fetch_kib_per_sec`, default 256 KiB/s). The scan runs on a background thread, one task at a time. It waits while the governor pauses or throttles the worker, so the CPU budget applies to it. It stops on STOP, on shutdown and when the task expires.

## 3. Verification

Recomputing every shard would make the workers pointless, so the verifier combines four cheap checks:

| Check | What it catches | Cost |
|---|---|---|
| **Log commitments.** Each claimed tile root must equal the log's own root for that tile, *proven against the log's signed checkpoint* (see "Trusting the log" below). A mismatch is a fault only after the verifier's own scan of that data tile matches the proven root. | A worker that did not download or process the log's real entries | A few small hash tiles per task, plus one data tile per mismatch |
| **Spot checks.** The verifier re-scans `spot_check_tiles` tiles per task (default 2), chosen from a secret seed: one uniformly, one among tiles that some worker reported matches for. Whole tile results are compared, including the names digest. | Omitted, altered or fabricated matches; skipped parsing | 2 of 8 tiles at the default shard size |
| **Cross-operator agreement.** Each shard goes to `replication` workers of distinct operators (default 2), and any disagreement triggers a full rescan by the verifier. | One lying operator | Only on disagreement |
| **Confirm before publish** (only when publishing is enabled). Every tile whose matches would become a warning is re-scanned before publication. The same is done for every tile with a match for a brand in `confirm_brands`, whether publishing is on or not. | Fabricated findings, even by colluding operators | Proportional to findings, not to volume |

Workers whose signed results differ from the log or from the verifier's rescan get a provable `incorrect-result` fault and are quarantined. Without access to the log, the verifier cannot settle disagreement: the task is recorded as `disputed` and nothing is published.

**Trusting the log.** The log's signature, not HTTPS, is the root of trust.
- **The checkpoint.** It must carry a valid RFC 6962 `TreeHeadSignature` (ECDSA P-256) by the log's **pinned key**, encoded as a C2SP note signature. Its origin must equal the **pinned origin**.
  - Key and origin come from the `ct-logs` evidence. For real logs they are taken from Google's CT log list v3 (`datasets/ct-logs/public-static-ct-logs.json`; the 17 usable classic logs are in `public-rfc6962-ct-logs.json`).
  - Signature lines from unknown keys (witnesses, other key types) are ignored.
  - A bad signature by the pinned key rejects the checkpoint.
- **Each tile root.** It is proven by recomputing the tree root of the signed size *through* that tile's level-1 entry, using the other hashes from the log's hash tiles at levels 0 and up. The result must equal the signed root.
- **What this buys.** A CDN, mirror or network attacker can no longer substitute hash tiles or a checkpoint. In follow mode, each new checkpoint must also provably extend the previous one, so a log that rewrites its history is detected over time. Verifiers that witness the log also compare their views, so a log that shows organisations different trees is caught too (below).
- **When verification fails.**
  - A checkpoint that does not verify, or is too old (an hour for a static log, 24 hours for a classic one), or is dated in the future, means no log access: disagreement is disputed and nothing is confirmed.
  - A tile whose root cannot be proven (hash tiles unavailable) leaves the task `insufficient`, to be retried. The verifier's own rescan of such a tile is not used against workers, so withholding hash tiles and forging a data tile cannot get honest workers faulted.
  - Partial hash tiles that the log has deleted after completing them are read from the full tile, as the spec allows.
- **Validation.** Validated on real logs (2026-11-17): Let's Encrypt Willow 2027h1 (1.23 billion entries) and Google ParcelYard 2027h1 (865 million). Their checkpoints verified with the pinned keys, and every scanned tile root was proven against them in about 0.5 s per tile, including hash-tile fetches.

**Inconsistent logs.** Two cases count as the log (or its CDN) serving inconsistent data:
- its hash tiles for a tile contradict its own signed checkpoint;
- the data tile the verifier downloads does not hash to the proven root.

Nobody is faulted, the tile is listed in `log_inconsistent_tiles`, and the task is `disputed`. If workers agree on a root that differs from the log and the verifier cannot fetch the tile to settle it, the task is not verified either.

**Residual risk.**

- Two colluding operators that omit the *same* real match, and report the tile as empty, are caught only by the uniform spot check: probability 1/`tile_count` per task (1/8 by default). Omission hides a finding; it cannot create a false one.
- Colluders that fabricate a match for the investigation report (publishing off) are caught when that tile is spot-checked. The second check is drawn from tiles that report matches. In `spot_checks_favour_tiles_with_reported_matches` (4-tile tasks, 3 tiles with matches) they were caught in 39 of 64 seeded runs, against 1 in 4 for a single uniform check. With publishing on, every published finding is confirmed anyway.
- **Split views are caught only between witnessing organisations.** A log that shows *every* CyberMesh organisation the same fork, while showing the public another, is not caught by CyberMesh alone. That needs witnesses outside the network.

**Witnessing: catching split views.** A log could sign one tree for some viewers and another for others, for example to hide a certificate from the monitors that would flag it. Each view is consistent on its own, so one organisation checking its own checkpoints cannot see it. Organisations that compare views can, and two checkpoints the log signed then prove it.
- **Who witnesses.** The coordinator witnesses the log it follows (unless `[ct] witness = false`), and independent verifiers the logs listed in `[ct_witness]`. Each uses its own verifier key.
- **What a witness does.**
  - It polls the log's checkpoint every `poll_secs` (default 60). It accepts the checkpoint only if it is signed by the pinned key, not older than the limit (an hour for a static log, 24 hours for a classic one) and consistent with the last one it accepted, and persists it in `state_dir/ct-witness.json`.
  - Every `publish_secs` (default 300), it cosigns its latest checkpoint and publishes it on the `checkpoints` topic. The cosignature is a C2SP `cosignature/v1` line, so it can be checked outside CyberMesh too.
- **Comparing views.**
  - A witness compares each peer's checkpoint with its own, once its own tree is at least as large.
  - It recomputes the root of its own tree's first `size` entries, and a consistency proof from that root to its own signed root, from hash tiles. The proof must verify, so the tiles are authenticated by its own checkpoint.
  - If the peer's signed root differs, the log has signed two trees that cannot both belong to one append-only log. Equal sizes with different roots need no tiles at all.
  - Tiles that cannot be read, or do not match, prove nothing either way: the comparison is retried up to 3 times.
- **The proof.** It is written to `state_dir/ct-split-views/`: both signed checkpoints, the peer's signed observation, the prefix root and the consistency proof (at most about log₂ of the tree size in hashes: some 30 for a real log). Anyone with the log's public key can check it offline:
  ```bash
  cybermesh ct verify-split-view --evidence <evidence> <proof.json>
  ```
- **What happens next.**
  - The log is no longer relied on. The coordinator halts following it (`ct_follow_halted`), and CT tasks of that log are settled as without log access, so disagreement is disputed and nothing is confirmed.
  - The witness keeps publishing its own view, so organisations that share it see the conflict too.
  - The state survives restarts, and a restarted coordinator stays halted. After investigating, remove the log from `ct-witness.json` (and run `cybermesh ct follow-reset` on the coordinator).
- **Saved state.** A checkpoint is cosigned only once it is saved in `ct-witness.json`, so a witness never cosigns a tree inconsistent with one it cosigned before, also across restarts. If the saved checkpoint no longer verifies (the pinned key or origin changed), the log is not witnessed until an operator removes its entry: starting afresh would lose that guarantee.
- **Bounds.**
  - Observations must be signed and cosigned by an enrolled verifier naming itself, and carry a checkpoint the log signed: a peer cannot fabricate a split view.
  - Each witness keeps at most one pending observation per peer and log, compared at most once a minute, at most 8 per job and for at most 2 minutes per job. A comparison downloads a few hash tiles of the witness's own checkpoint, cached across the observations it compares.
  - A peer that the receiver's manifest does not know as a verifier yet is ignored, not penalised.
- **Counters** are in the node's report under `ct_witness`: checkpoints accepted, observations published, received and refused, comparisons consistent and inconclusive, split views and proof files.

**Noticing a coordinator that stops tasking a log (`[ct_expect]`).** A verifier's records say which tiles were scanned, not how large the log was, so a coordinator that scans up to tile N and stops looks like a short run. Whether a coordinator follows a log forever is its own `[ct] follow` setting, so a verifier cannot assume that stopping is wrong. An organisation that **expects** a log to be followed says so in its own verifier configuration, and the verifier compares two things it already has.
- **The rule.** For each expected log, `lag` is the number of full tiles in the head of the last checkpoint this verifier accepted (from `[ct_witness]`) minus the end of the highest tile range an enrolled issuer has tasked for that log, and `idle` is the time since the newest task for the log arrived, or since this verifier process started if that is later (so the time a verifier was down is not counted as silence from the coordinator, and a restart gives a coordinator one full idle period to be heard). It warns when `lag > max_lag_tiles` **and** `idle > max_idle_secs`, repeats the warning every hour while that holds, and says once when it ends. Both limits are needed: a large lag on a log that is being tasked is a coordinator catching up, and a long silence on a log that has not grown is a quiet log. If the verifier has not accepted a checkpoint of the log yet, it says nothing.
- **A task that cannot be real is not counted.** A signed task whose range ends beyond any log (past tile 2^40), or more than 65,536 tiles past this verifier's own head, is ignored with a warning: otherwise one such task from an enrolled issuer would move "tasked up to" out of reach of the head for good, and the warning could never fire again.
- **What it saw is saved** in `state_dir/ct-expect.json` (written only when something changed, and not more than once a minute after a failed write), so a restart does not forget which tiles were tasked. The verifier's report has a `ct_expect` section: per log, the head in tiles, the tile tasked up to, the lag, the idle time, whether it is warning and how many warnings it has logged.
- **What it does not do.** It never penalises anyone and cannot say why tasks stopped: the coordinator may have stopped following the log, tasks may not be reaching this verifier (gossip), or this verifier may be cut off. It sees only what this verifier sees, so two verifiers can disagree. **A coordinator that keeps re-issuing old tiles resets the idle clock and is not detected.** It adds nothing to a task, a record or the manifest.
- **The defaults** (1,024 tiles and 1,800 s) are a starting point, not a measurement from a pilot: the real static logs grow about a tile a second, and the coordinator polls every 60 s for up to 256 tiles, so a lag that large is a quarter of an hour or more. A classic log can grow far more slowly, so the idle time matters more there. Tune them with the first organisation's data.

## 4. Measurements on real CT data (2026-11-17)

These are one-off measurements with `cargo run -p cybermesh-ct --features http --example scan_log`. They are ordinary monitor traffic and were not repeated in automated tests.

| Log (static CT API) | Tiles | Entries | Unparsed | Tile roots equal to the log's | CPU per entry | Decoded bytes per entry | Brand signals |
|---|---|---|---|---|---|---|---|
| Let's Encrypt Willow 2026h2 | 20 | 5,120 (191/256 precertificates in the first tile) | 0 | 20/20 | 105 µs | 2,053 B | 12 (engine 0.3.0) |
| Let's Encrypt Willow 2027h1 | 40 | 10,240 (15,625 names) | 0 | 40/40 | 70 µs | 1,543 B | 417 (engine 0.4.0) |

- **Transfer.** A full tile is 165 KB on the wire with gzip, versus 523 KB uncompressed: about 645 B per entry.
- **Total volume.** All 63 usable or qualified tiled logs in Google's CT log list grew by about **243 million entries per day**, measured over 60 s.
- **What the brand signals are.** In the 2027h1 sample, most of the 417 signals were `*.fabric.microsoft-int.com`, which is Microsoft's own infrastructure. The brand table lists `microsoft.com` and related domains but not `microsoft-int.com`, so these look like impersonation. The 2026h2 sample showed `cloud.*` matching the token `icloud`, which was fixed in engine 0.4.0.
- **Conclusion.** On real data, *brand token appears in a name* is dominated by the brand owners' own services. CT findings are therefore investigation material by default, not warnings.

## 5. Publication policy

| Setting (`[ct.policy]`; `[ct_policy]` in `verifier.toml`) | Default | Meaning |
|---|---|---|
| `publish_warnings` | `false` | When false, CT findings appear only in `cybermesh ct report`. |
| `publish_min_score_bp` | `7000` | When publishing, the minimum score from the verifier's own assessment. |
| (fixed) | — | A published finding needs a `brand-lookalike` or `idn-homograph` signal. A brand token alone is never enough. |
| (fixed) | — | CT findings are capped at `warn`, never `block`, even for feed-listed names. |
| `min_operators` | `2` | Distinct operators that must agree on a shard. |
| `spot_check_tiles` | `2` | Tiles re-scanned per task (the first uniformly, the second among tiles that report matches). |
| `check_log_roots` | `true` | Compare every tile root with the log's root for that tile, proven against its signed checkpoint. |
| `confirm_brands` | `[]` | Brands from the pinned brand table whose matches this verifier confirms. Every tile with a match that its own engine attributes to one of them is re-scanned before the record is signed, so it is listed in `tiles_rescanned`. A tile that cannot be re-scanned stays unconfirmed and the task is settled as without it. Nothing is published because of it. At most 64, and only with `check_log_roots`. A verifier or coordinator with a name that is not in the table refuses to start. For verified brand alerts ([design-verified-brand-alerts.md](design-verified-brand-alerts.md)). |

## 6. Does donated capacity help here?

| | Lexical domain checks | CT monitoring, all tiled logs |
|---|---|---|
| CPU per item | about 20–30 µs | about 70–105 µs |
| Volume | ad hoc batches | about 243 M entries/day |
| Continuous CPU | negligible | about 0.2–0.3 of one core |
| Bandwidth | none | about 157 GB/day gzip (about 15 Mbit/s) |
| Workers at a 1 % CPU budget | one is enough | about 20–30 (40–60 with 2× replication) |
| Verifier cost | full recomputation (cheap) | hash tiles (about 30 MB/day) + 2/8 spot checks + confirmations |

CT monitoring is the first CyberMesh workload large enough that pooling many small donated slices is a natural fit, and the verifier needs only a fraction of the work. **A single dedicated server with about a third of a core and about 15 Mbit/s could also do it.** The decentralised version's value is independent verification by several organisations and not depending on one provider, not raw capacity.

## 7. Using it

```bash
# Pin logs in the evidence bundle (see datasets/ct-logs/public-static-ct-logs.json and public-rfc6962-ct-logs.json for real ones)
cybermesh evidence pin --dir <evidence>
cybermesh ct checkpoint --evidence <evidence> --log <log-id>
cybermesh ct scan --evidence <evidence> --log <log-id> --tiles 4        # one-off local scan
cybermesh ct report --records state/coordinator/records --manifest manifest.json \
  --root governance-root.json --evidence evidence --out ct-report.json   # per-brand investigation report, with the tile gaps
```

Coordinator (`coordinator.toml`):

```toml
[ct]
log_id = "letsencrypt-willow-2027h1"
tile_count = 64          # omit first_tile to start at the most recent full tiles
tiles_per_task = 8
replication = 2
follow = true            # keep following the log as it grows (otherwise: scan once)
poll_secs = 60           # checkpoint poll interval
max_tiles_per_poll = 256 # new tiles scheduled per poll at most
# until_tile = 5000000   # optional: stop (with exit_when_done) once tiles below this are settled
witness = true           # witness the followed log with the other verifiers (the default)

[ct.policy]
publish_warnings = false # investigation report only (recommended)
```

**Following a log.** With `follow = true` the coordinator polls the log's checkpoint every `poll_secs` and schedules each newly completed full tile.
- **Which checkpoints are accepted.** A checkpoint is accepted only if it is signed by the pinned key, not older than the limit (an hour for a static log, 24 hours for a classic one), and **proven to extend the previous one**. The proof is an RFC 6962 consistency proof assembled from the log's hash tiles, and both signed roots are recomputed from it.
  - A validly signed checkpoint that does not extend the previous one means the log rewrote its history, or is showing different trees to different viewers. It is counted (`ct_log_inconsistencies`) and logged, and the coordinator keeps the old head and schedules nothing from it.
  - After 3 such checkpoints in a row, following **halts** (`ct_follow_halted`). A bounded run then ends and `coordinator run` exits with an error. After investigating, `cybermesh ct follow-reset --state <state_dir>/ct-follow.json` clears the saved head while keeping the resume point.
  - A smaller, older checkpoint (a lagging mirror) is only treated as stale.
  - Pending tasks are verified against a checkpoint that must itself extend the followed head, never against a forked view. If the log then serves a checkpoint older than the head, the head itself is used, as long as it is within the age limit.
- **Backlog limits.** At most `max_tiles_per_poll` tiles are scheduled per poll, and none while `4 × max_inflight` CT batches are already waiting. The rest wait for later polls (`ct_lag_tiles` in the report).
- **Restarts and failures.** Progress is kept in `state_dir/ct-follow.json`: the last accepted signed head and the first tile not yet **verified**. A restart resumes there and checks the next checkpoint against the saved head.
  - Batches that were abandoned (too few workers) or not verified after their attempts are scheduled again on later polls, up to 3 times.
  - Tiles still unverified after that are counted (`ct_tiles_unverified`) and keep the resume point, so a later run scans them again. Tiles are never silently skipped.
- **Live rates.** On real logs (2026-11-17), Let's Encrypt Willow 2027h1 and Google ParcelYard 2027h1 each grew by about one full tile per second. Both checkpoints in each pair verified, and the consistency proof between them took under a second (`cargo run -p cybermesh-ct --features http --example follow_log`).

Worker (`[resources]` in `worker.toml`): `ct_scanning = true` and `ct_fetch_kib_per_sec = 256`.

Independent verifier (`verifier.toml`), to witness logs with the coordinator and the other verifiers:

```toml
[ct_witness]
logs = ["letsencrypt-willow-2027h1"]   # log ids from the pinned ct-logs evidence (at most 16)
poll_secs = 60                         # 10..=3600
publish_secs = 300                     # 60..=3600
```

The coordinator accepts the same `[ct_witness]` section for further logs.

To be told when the coordinator stops tasking a log you rely on (§3), a verifier adds `[ct_expect]`; every log in it must also be in `[ct_witness]`, because the head to compare with comes from witnessing it:

```toml
[ct_expect]
logs = ["letsencrypt-willow-2027h1"]   # at most 16, each also in [ct_witness]
max_lag_tiles = 1024                   # warn only when the head is this many full tiles past the tasks seen...
max_idle_secs = 1800                   # ...and no task for the log has arrived for this long
```

### Keeping the brand table current

On real CT data most brand signals are the brand owners' own services (§4). `cybermesh evidence suggest-owned-domains` finds such domains in a `ct watch` run, so a maintainer can add them to the brand's `legitimate` list:

```bash
cybermesh evidence suggest-owned-domains --run <ct watch run dir> --evidence <evidence> \
  --from-ms <start> --to-ms <end> --out suggest.json --write-brands brands.suggested.json
```

- **Rule.** A domain is suggested for a brand only if a certificate in the window also names a domain already on that brand's list, or one suggested this way. A CA validates every name on a certificate, so one that names both domains was requested by someone who controls both. This is the rule of revision 1 of the CT evaluation ([ct-evaluation.md](ct-evaluation.md) §5.1).
- **Counting certificates.** Each certificate counts once, however often it was logged: as a precertificate and as a certificate, in several logs, or reissued with the same names. Certificates are told apart by their set of names.
- **Guards.**
  - A candidate needs at least `--min-flagged` (default 10) names flagged for the brand.
  - Domains on the evidence's hosting-platform list are never suggested, because names under them belong to customers.
  - Neither is a domain whose certificates name more than `--max-co-domains` (default 100) domains the brand does not own. That marks a multi-tenant service where anyone can get a name.
  - `--min-shared` (default 1, as in revision 1) can ask for more shared certificates. Genuine links often rest on one certificate, reissued many times.
- **Domains** are grouped as the engine groups them, by the Public Suffix List including its private section. A name such as `bucket.s3.amazonaws.com` is therefore its own domain, not part of `amazonaws.com`, since anyone can create one.
- **Output.**
  - The report lists each suggestion with its evidence, and each rejected candidate with the reason.
  - It also counts input that could not be read. Unreadable lines and damaged segments are reported, and a run with no name segments, or a `matches.jsonl` with no readable line, is refused.
  - `--write-brands` writes the extended brand list for review. Outputs are refused inside the evidence or run directory, so the evidence is never changed, and an updated list must be pinned again (`cybermesh evidence pin`) like any evidence.

Suggestions are evidence for a maintainer, not a confirmation by the brand owner.

**Applied to the dev window of the CT evaluation** (days 1–2, 2026-11-18 18:05 to 2026-11-20 18:05 UTC). Only certificates logged in that window were read.
- **Input.** 1.27 million distinct certificates (3.88 million log entries) named one of the 348 domains with at least 10 flagged names for a brand. Three name segments were incomplete: those `ct watch` was still writing, past the window.
- **Suggested: 13 domains**, including the six of revision 1. Five rest on a single certificate, and those five certificates were checked by hand. For example, the one linking `microsoft-int.com` names `applications`, `apps.dev` and `identity` under both `microsoft.com` and `microsoft-int.com`, and was logged 56 times over 30 hours. The one for `cpdomaintest.in` also names `captivateprime.adobe.com`, Adobe's learning platform, and looks like its test domain.

  | Brand | Suggested domain | Flagged names | Certificates shared with the brand | Shares most with |
  |---|---|---|---|---|
  | adobe | `cpdomaintest.in` | 18 | 1 | `adobe.com` |
  | amazon | `amazonaws.com.cn` | 119,138 | 2 | `amazon.com` |
  | amazon | `amazonwebservices.com.cn` | 8,338 | 6 | `amazonaws.com.cn`, itself suggested |
  | amazon | `amazon.dev` | 2,940 | 7 | `amazon.com` (7) and 14 other Amazon domains |
  | amazon | `aws.dev` | 59 | 34 | `amazonaws.com` (31), `amazon.com` (3) |
  | amazon | `amazonoperations.app` | 30 | 1 | `amazon.com`, `amazon.dev` |
  | amazon | `a2z.com` | 11 | 22 | `amazonaws.com` (21), `amazon.com` (2) |
  | chase | `jpmchase.net` | 20 | 10 | `jpmorgan.com` (9), `chase.com` (1) |
  | microsoft | `microsoft-int.com` | 113,286 | 1 | `microsoft.com` |
  | microsoft | `microsoft.us` | 55 | 1 | `azure.com`, `microsoft.com` |
  | microsoft | `microsoft-ppe.com` | 14 | 3 | `microsoft.com` (3), `windows.net` (3) |
  | netflix | `netflix.net` | 542 | 2 | `netflix.com` |
  | netflix | `netflixstudios.com` | 26 | 1 | `netflix.com`, `netflix.net` |

- **Rejected.**
  - `sslip.io` (for 8 brands) and `nip.io` (for 3) give anyone a name for an IP address. `onmicrosoft.com` holds Microsoft 365 customers' tenant names. All three are hosting platforms. A first version of the command without this guard suggested `sslip.io` and `onmicrosoft.com` for Microsoft, which is why they are now on the list.
  - 323 shared no certificate with the brand's domains, among them `amazonaws.eu`, `amazongamelift.com` and `microsoft-falcon.net`. They stay flagged.

The 13 domains are now in `datasets/demo/evidence/brands.json`, and the three platforms in `hosting-platforms.txt`.

**Effect on the dev window**, re-scored offline with `ct evaluate --rescore-evidence`. The run's other evidence is unchanged; the three new hosting platforms change no score here, as none of them is on the popularity list.

| Days 1–2 | v0.3.2 brand list | Revision 1 (6 domains) | This list (13 domains) |
|---|---|---|---|
| Names flagged at warn level | 330,621 | 87,841 | 87,700 (−73.5 %) |
| Names flagged at signal level | 376,484 | 132,233 | 132,036 |
| Names flagged at block level | 2,652 | 2,644 | 2,628 |
| Confirmed phishing hosts caught at warn level | 13 | 13 | 13 |
| Lead time (warn, median) | 24.1 h | 24.1 h | 24.1 h |

- **No detection is lost.** A brand's own domains on its list only remove flags for names under them, and no confirmed phishing host in any feed of the run is under one of the 13 domains: not in the OpenPhish history (12,153 commits), nor in its snapshots or phishunt's. Recall at every level and the lead times are unchanged.
- **Almost all the reduction comes from the six domains of revision 1.** The seven others remove about 140 more names. They are brand-owned too, so they belong on the list, but they matter little for volume.
- **Not the same denominator.** This run scored against slightly more confirmed hosts (558, against 556), because more feed snapshots had arrived.
- **Dev window only.** These are tuning-window figures, not an evaluation result. The evaluation itself scores the bundle it started with and the frozen revision 1 ([ct-evaluation.md](ct-evaluation.md) §5.1).

## 8. Limitations and next steps

- **Classic RFC 6962 logs are supported, with limits.** A `ct-logs` entry with `"api": "rfc6962"` (omitted for static logs) names a classic log by its API prefix (the part before `ct/v1/`); its `origin` is a name you choose, because a classic log has none and its signature does not cover one. Workers, verifiers, the coordinator (including following) and witnesses then use it like a static log. Differences: a tile is 256 entries fetched with `get-entries` (a log may need several calls), the tile root is proven with a `get-proof-by-hash` audit path of one of its entries instead of hash tiles, and consistency comes from `get-sth-consistency`. Only ECDSA P-256 logs work. A tile costs two to three requests (measured 3.2 per tile with polling, following Wyvern), and the CLI's request counters do not include the audit-path and consistency calls. Classic logs are those of DigiCert, Cloudflare, Sectigo and TrustAsia (17 usable on 2026-11-21, against 63 static), listed in `datasets/ct-logs/public-rfc6962-ct-logs.json` with keys from Google's CT log list v3.
  - **Checked against the live logs on 2026-11-21.** `ct checkpoint` verified all 17 signed tree heads with the pinned keys. `ct scan` of the two newest full tiles of each log gave 0 unparsed certificates and 2 of 2 tile roots proven for 16 logs. A classic log's `get-entries` answer also carries each entry's certificate chain, which cannot be left out: the real logs sent about 6 KiB per entry (decoded), against about 1.5 KiB for a static log, so following a classic log costs about four times the bandwidth per entry. Plan bandwidth and `ct_fetch_kib_per_sec` for that.
  - **Tree heads are older.** A static log signs a new checkpoint every few seconds. A classic log only has to sign one per maximum merge delay (24 hours), and real ones do so far less often: Cloudflare Nimbus2026 went more than an hour between heads on 2026-11-22 (its head was 61 minutes old and unchanged), which a one-hour limit refuses as stale. A classic log's head is therefore accepted up to 24 hours old. Following still requires each new head to be proven to extend the last, so a replayed older head cannot roll the log back; it only makes a monitor see an older tree for a while.
  - **Some logs serve their newest entries late.** Sectigo Tiger2026h2 answered `get-entries` with HTTP 400 for the newest ~1,000 entries, while its signed tree head already counted them. Tiles that close to the head are then unavailable, not wrong: a worker's task for them fails and a follower retries on its next poll. Scan a few tiles behind the head (`--first-tile`) when you want a one-off result.
- **Parser version is part of the engine version.** `x509-parser` is pinned to `=0.18.1` and recorded in `ENGINE_VERSION`, because it determines which names are extracted.
- **Witnesses are CyberMesh's own verifiers.** Their cosignatures use the C2SP format, but they are not yet exchanged with external witness networks (C2SP `tlog-witness`). A log showing every CyberMesh organisation the same fork is therefore not caught. The cosignatures are Ed25519; C2SP recommends ML-DSA-44 for new witnesses.
- **Pinned keys must be maintained.** When a log's key or URL changes, the `ct-logs` evidence (and its pin) must be updated, as for any evidence.
- **Brand table.** `evidence suggest-owned-domains` proposes brand-owned domains from CT data, and the shipped table includes 13 found this way (§7). Lists confirmed by the brand owners are still needed before CT warnings can be enabled responsibly.
- **Verifiers.** Independent verifiers check CT shards with their own log access and their own secret spot-check seeds, so their spot checks are independent of the coordinator's. A published CT warning needs the manifest's `min_verifiers` verifier operators.
- **One coordinator per log, and it decides which tiles are tasked.** A single coordinator follows each log. Independent verifiers check its tasks but do not poll the log themselves. A coordinator cannot forge results or records (workers and verifiers sign those), but it can leave tiles out, as an issuer can for domains (threat model T15), and no verifier would notice a gap in the middle: it only sees the tasks it is given. The same hole appears when a task is abandoned or never verified. `cybermesh ct report` now lists these holes: for each log, the runs of tiles between its verified ranges that no verified record covers, told apart as *no record* (never tasked, or the records are not among those given) and *attempted, not verified* (a disputed or insufficient record). Names in those tiles are missing from the report, so read the gap lines with it. It does not list tiles after a log's last verified tile, since records do not say how large the log was: a coordinator that simply stops looks like a short run in a report. A verifier that witnesses a log and lists it in `[ct_expect]` does track the head and warns when tasking falls behind it (§3), but that catches a coordinator that **stops**, as seen by that one verifier; it does not catch tiles left out in the middle, a coordinator that keeps re-issuing old tiles, or an organisation that has not configured it.
