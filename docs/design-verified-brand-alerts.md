# Design: verified brand alerts from the network's CT scans

Status: **steps 1 to 6 are done: steps 1 to 5 are built (sections 3.1 to 3.3, the measurements in sections 5 and 11 and the comparison in section 10) and step 6 decided to keep the confirm list in each verifier's configuration and not to start the engine change for hyphen-split names yet (section 12).** This is a plan for a prototype. This uses the CT scanning and verification that exist today ([ct-monitoring.md](ct-monitoring.md)) and adds no message type and no evidence format.

## 1. The gap

`cybermesh brand-watch` gives one organisation certificate alerts for its own domains and lookalike domains ([brand-watch.md](brand-watch.md)). It runs as one process and scans all the tiles of the logs it follows. For the default logs, this comes to about 45 GB of downloads a day. No second organisation is checking its alerts.

The network is already scanning these logs. Workers from two different operators are scanning each tile. Verifiers are proving each tile root using the signed checkpoint from the log and scanning some tiles themselves. Each verifier will then sign a record that lists all brand matches of the task (`ct.matches`). These matches only reach people through `cybermesh ct report`, a report per brand built after the run. No part of CyberMesh turns them into alerts for one organisation. No part of it tells that organisation how many others have checked an alert.

The pilot invitation already offers the option to add an organisation's brands to the network's brand table ([pilot.md](pilot.md)). This design would turn verified records into alerts for such a brand.

## 2. What a verified alert means

An alert will name one certificate and one brand. This will be verified when three things are true.

1. **The certificate is in the log.** The alerting node will download the data tile itself and prove it using a checkpoint signed with the log's pinned key, as brand-watch does today. Nobody else would need to be trusted for this.
2. **The engine flags it for the brand.** The alerting node will run the engine on the certificate's names, at the engine version and evidence that the task pins. The engine is deterministic so anyone with the same engine and evidence will get the same answer.
3. **At least `min_confirming` verifier operators confirmed the tile.** Each one signed a record with status `verified` for a task that covers the tile. The tile is in the record's `tiles_rescanned` and the record shows the match.

A verifier only puts a tile in `tiles_rescanned` after scanning it itself from the log. A worker that has a different result for this tile will be faulted and the record is not `verified` with this worker's result. Thus, the match in a verified record where a tile is re-scanned is the verifier's own finding and not a claim made by a worker. Step 1 (section 9) adds a test to verify this property.

Points 1 and 2 stop false alerts. No worker or verifier can make the alerting node report a certificate that the log does not contain, or one that the engine does not flag. Point 3 is what the other organisations add. This does not make false alerts harder, because points 1 and 2 already do that. It adds independent scans of the tiles that have the matches, and two operators' scans of each tile. Section 5 explains how far it goes against a hidden match.

## 3. Proposal

### 3.1 Verifiers confirm every tile with a match for chosen brands

Today a verifier re-scans up to 2 tiles per task (`spot_check_tiles`). It would also re-scan all tiles whose matches would be published as warnings. This never happens with the default policy. A new setting in the CT policy lists brands to confirm:

```toml
[ct_policy]                   # verifier.toml ([ct.policy] in coordinator.toml)
confirm_brands = ["paypal"]   # names from the pinned brand table
```

The verifier will re-scan each tile with a match that its own engine attributes to a listed brand. It will then sign the record. This is the same code path as confirm-before-publish (step 5 in `crates/cybermesh-verifier/src/ct.rs`). However, it has a different condition. A re-scan that is different would mean a full re-scan. This would be the same as what is happening today. Nothing would be published. `publish_warnings` would not change and these matches would not be added to releases. The record format would not change as well, since `tiles_rescanned` already contains the confirmed tiles.

The verifier attributes a match to a brand with `Engine::brands_signalled`, which names every brand of a name. A finding's detail stops at 200 characters, so reading the brand from it could miss one in a name stuffed with other brands' tokens. At most 64 brands can be listed. A verifier or coordinator with a name that is not in the brand table refuses to start, and `cybermesh doctor` reports it. The setting needs `check_log_roots`, so that every confirmation is proven against the log's signed checkpoint. A tile whose re-scan cannot be made, for example while the verifier has no verified checkpoint, stays out of `tiles_rescanned` and the task is settled as it would be without `confirm_brands`. Failing the task would protect nothing, since nothing is published from a confirmation, and the alert in section 3.2 needs the tile in `tiles_rescanned` anyway.

Each verifier organisation will choose the brands it confirms. An organisation that wants alerts for its brand will need to ask at least `min_confirming` verifier organisations to list it. This can be done in the same way it asks the network to add the brand to the brand table.

### 3.2 brand-watch reads verified records instead of scanning every tile

A new mode of `cybermesh brand-watch` reads records instead of scanning the logs:

```bash
cybermesh brand-watch --domain paypal.com \
  --records state/verifier/records --records state/verifier/received-records \
  --manifest manifest.json --root governance-root.json --evidence evidence \
  --min-confirming 2
```

The organisation runs it on the node of its own independent verifier. This node is already receiving all records from the `records` topic. This command will do five things for each new record.

1. It authenticates the record as `ct report` does. An enrolled verifier has to have signed it. The named verifier has to be the signer and belong to the named operator.
2. It keeps the matches that its own engine attributes to the brand in tiles of records with status `verified`.
3. It waits until `min_confirming` distinct verifier operators have confirmed the tile (section 2, point 3).
4. It downloads that one data tile and proves it using a signed checkpoint. Then it runs brand-watch's own certificate check on the entry. This gives the issuer, serial number, validity, and all the names.
5. It writes the alert as brand-watch does: `alerts.jsonl`, `seen.jsonl` (each certificate once), the webhook and `events.jsonl`.

The alert will have a new field `confirmed_by` that would contain the verifier operators and the digests of their records. Records that are already handled would be kept in the state directory and would not be repeated after a restart.

The brand will be taken from the pinned brand table and not from `--domain`. This command will not start if no brand in the table has every `--domain` among its legitimate domains. A subscriber would then not be able to believe that it is watching a brand that the network does not scan for.

A match that fewer than `min_confirming` operators have confirmed after `--confirm-wait-secs` (default: one hour) is written to `events.jsonl` with the operators that have confirmed it. It is not lost: it stays pending and is alerted if more operators confirm it later.

### 3.3 Saying what was not covered

A silent alert stream needs to say why it is silent. Network mode writes three kinds of events and prints them.

- **Gaps.** Ranges of tiles that are not covered by any verified record but are between verified ones. These are the gaps that `ct report` shows today.
- **Truncated tiles.** A tile whose matches hit the cap (16 per tile, 4 per certificate) might have lost a match for the brand. The node will download these tiles and scan them itself. An alert from this tile would have an empty `confirmed_by` since no verifier has seen its match.
- **Lag.** The number of tiles between the newest verified tile and the head of the log's latest signed checkpoint, at most once an hour for each log.

## 4. Cost

**Verifiers.** A verifier that confirms a brand would need to re-scan one data tile for each tile that has a match for this brand. In the 90-second `paypal.com` run in [brand-watch.md](brand-watch.md), brand-watch scanned about 350 to 400 tiles (40 backfilled for each log and the new ones). Brand-watch alerted 3 certificates. If this rate is kept, confirming one brand of this size would re-scan less than 1 % of all tiles. This is just an estimate from one short run and needs to be measured. The cost would increase with each confirmed brand. With every brand of the table confirmed it would be close to a full re-scan. This is due to the fact that on real data most tiles have some brand match ([ct-monitoring.md](ct-monitoring.md) §4). Section 10 measured six brands on a live log: the coordinator's verifier re-scanned 80 % of the tiles, most of it for one brand under an active campaign. Over 2 hours of the live log it was 68 % (section 11).

**The subscriber.** It only downloads one data tile and a few hash tiles for each confirmed match and each truncated tile. It does not download all tiles. At 1 % of tiles it would be about 0.5 GB per day and not 45 GB for the default logs. It also runs an independent verifier that downloads hash tiles for each task as well as the tiles it re-scans ([ct-monitoring.md](ct-monitoring.md) §6). Section 11 measured 18.7 to 28.8 GB per day for one log, most of it for this verifier.

**Workers.** No change.

## 5. What it protects against

| Attack | Standalone brand-watch | Network mode |
|---|---|---|
| A worker or verifier invents a certificate or a match | does not apply | refused: the node proves the tile and checks the names itself (section 2, points 1 and 2) |
| One worker operator hides a match | does not apply | caught: the other operator's result differs and the verifier re-scans the whole task ([ct-monitoring.md](ct-monitoring.md) §3) |
| Two colluding worker operators hide the same match | does not apply | caught only by a verifier's uniform spot check (below) |
| The coordinator never tasks a tile | does not apply | listed as a gap (section 3.3), and a coordinator that stops is noticed by `[ct_expect]` |
| A log shows different trees to different viewers | not caught | caught between witnessing organisations ([ct-monitoring.md](ct-monitoring.md) §3) |

Hiding is the weak point. Two colluding operators that leave out the same match would be caught only when a verifier's uniform spot check picks that tile. With 8 tiles per task, a verifier would choose this one with a probability of at least 1/8. Independent verifiers use their own secret seeds. The probability of a hidden match surviving with 2 verifiers would be at most (7/8)² ≈ 77 %. After getting caught, both workers would get a provable fault and would be quarantined. The task would be scanned again. Hiding 10 matches in 10 tasks without getting caught has a probability of at most (7/8)²⁰ ≈ 7 %.

Step 3 measured this with fixed seeds on a task of 8 tiles. The default 2 spot checks were used (`crates/cybermesh-verifier/tests/ct_hidden_matches.rs`). One operator that hid a match was caught in all 384 runs. This is due to the fact that its results are different from the other operator's. So the verifier re-scans the task and faults it. This causes the task to not be verified and to be scanned again. Two colluding operators that hid the only match of a tile were caught by one verifier in 133 of 1,024 runs (13.0 %). The rule gives 1/8. The hidden match was able to survive two verifiers in 761 of 1,024 runs (74.3 %). The rule gives (7/8)² ≈ 76.6 %. One hidden match in each of 10 tasks was able to survive two verifiers in 17 of 256 runs (6.6 %). The rule gives 6.9 %.

The second spot check is taken from the tiles that have shown matches. Thus, it can also choose the tile when another match is still found in it. In this case, the colluders were caught in 26.2 % and 32.3 % of 1,024 runs. The rule gives 1 − (7/8)(4/5) = 30 % with 5 of the 8 tiles showing matches. When the hidden match's brand is in `confirm_brands` and the tile also has another match for this brand, the verifier re-scans the tile and caught them all the time. When no match for that brand is left in the tile, `confirm_brands` changed nothing.

Standalone brand-watch scans all tiles itself. Therefore, it will hide nothing except if its machine fails. Network mode gives this up to cost less. Using the estimate in section 4 it would need about 1 % of the downloads. It relies on worker operators not colluding. A subscriber that wants more can raise `spot_check_tiles` in its own verifier. By re-scanning a share p of the tiles it can find a hidden match with probability of about p. This will cost about p of the cost of scanning all tiles.

## 6. Alternatives

- **A separate list of watched brands in the evidence.** Brands for alerts would not enter the table that warnings use. This would ensure that an organisation's brand cannot change what the network is publishing. This would change the evidence format. Therefore, all nodes would need to upgrade together. The pilot already offers to add brands to the shared table. This would be the better choice if operators are asked to watch brands that they do not want to protect with warnings.
- **The confirm list in the evidence instead of each verifier's configuration.** Each verifier would confirm the same brands. A subscriber would not need to ask each verifier organisation. The upgrade cost would be the same. It should wait for the prototype to measure the cost per brand. Step 6 kept the list in the configuration (section 12).
- **Workers report every name.** A subscriber could then match its own brand definition without the shared table. A tile holds about 390 names on average (15,625 names in 10,240 entries, [ct-monitoring.md](ct-monitoring.md) §4). However, the cap is 8,192 names per tile. A 16-tile result would be much over the 256 KiB message limit, so it is rejected.
- **Only standalone brand-watch.** It is simpler and covers all the tiles of followed logs. It trusts no other operator. It costs about 45 GB a day and has no second organisation.

## 7. What stays uncovered

- **Certificates for the organisation's own names.** A name under one of the brand's legitimate domains would have no brand signal and workers would not report it. Network mode cannot alert on a certificate that someone else has obtained for the organisation's own names. Standalone brand-watch can, with `OWN` alerts.
- **Lookalikes split by hyphens.** brand-watch also checks the names where the hyphens in the labels are removed. However, the engine does not do so. Network mode will miss `pay-pal-login.net` for the token `paypal` until the engine does this. This will change the `ENGINE_VERSION` and all nodes would need to update at the same time. Step 6 decided not to start this yet (section 12).
- **Logs.** Only logs that a coordinator follows are covered. Each log has one coordinator ([ct-monitoring.md](ct-monitoring.md) §8).
- **Detection quality.** This is the engine's. Some confirmed phishing hosts of protected brands had their own host name in their certificate. In the CT evaluation signal-level brand matches flagged 80 out of 83 of these hosts. They flagged 7.5 % of all confirmed hosts that are visible in the logs ([ct-evaluation.md](ct-evaluation.md) §8.1).
- **Checks by a third party.** An alert names record digests. A registrar or CERT would need the records, the manifest, and the evidence to check it. A self-contained alert with a Merkle inclusion proof of the certificate is a later step.
- **Independent operators.** Other organisations do not run workers and verifiers yet. Until they do, `confirmed_by` will name organisations that one person runs. This is the case in the demo, where five organisations are running on one machine. This would show the mechanism and not independence.
- **Latency.** An alert is waiting for the coordinator's poll (60 s), the scan, `min_confirming` verifications and the record distribution. `ct watch` has measured a median of 10 s from log entry to scan. Section 11 measured a median of 84 to 90 s from the certificate's timestamp in the log to the alert.

## 8. Open design questions

- **Does the subscriber's own verifier count towards `min_confirming`?** Decided: yes with a default of 2. This makes sure that each alert is confirmed by at least one other organisation.
- **`--confirm-wait-secs`.** Decided: one hour. Verifiers finish a task within minutes. Therefore, one hour will separate a verifier that does not confirm the brand from one that is slow.
- **Truncated tiles.** The frequency in which a tile would hit the cap in today's brand table is not measured. If it is often then the node's own scans of truncated tiles would be a large share of its costs. Section 11 measured 24 in 1,000 tiles. For coinbase these tiles were most of what brand-watch downloaded.

## 9. Steps and tests

1. **`confirm_brands` in the CT policy** (`cybermesh-verifier`, built). Tests: all tiles with a match for a listed brand will go into `tiles_rescanned`. A re-scan that differs will need a full re-scan. No matches confirmed this way will be published. A verified record would have the matches of a re-scanned tile equal to the verifier's own scan.
2. **brand-watch network mode** (sections 3.2 and 3.3, built). Tests: a worker that invents a match will not give an alert. Records from fewer than `min_confirming` operators will not give an alert. A record where the `tiles_rescanned` does not have the tile will not count. A record where the signer is not the named verifier will be refused. A restart will neither lose an alert nor repeat a certificate.
3. **Hidden matches** (built, section 5). If one operator hides a match it is caught and faulted. If two colluding operators hide the same match they are caught at some rate over seeded runs. This rate is compared to section 5.
4. **Same alerts as standalone** (built, section 10). In the local demo with live logs, network mode and standalone brand-watch watch the same brand on the same tiles. All `LOOKALIKE` alerts from the standalone run would need to be in the network mode, except hyphen-split ones, which would be counted. Any other difference would be a bug.
5. **Measurements** (built, section 11). Confirmations per brand per hour, the amount downloaded per day by the subscriber, the time it takes from the log's timestamp to the alert, and how often tiles are truncated.
6. **Then decide** from the measurements if the confirm list would go into the evidence (section 6). Also decide if the engine change for hyphen-split names should start (decided, section 12).

## 10. Network mode against standalone (step 4)

`scripts/brand-alerts-compare.sh` runs both modes on the same fixed range of a live log. On 2026-12-11 it took the 256 most recent full tiles of Let's Encrypt Willow 2027h1 (65,536 entries). It has also taken six brands of the pinned table: coinbase, metamask, binance, facebook, amazon, and apple. The local network had a coordinator, 5 workers from 4 organisations, and one independent verifier. There were 8 tiles for each task. Both verifier operators have confirmed the six brands. It verified all 32 tasks without any faults. A standalone brand-watch was run once for each brand using the table's legitimate domains and tokens.

Standalone has given 362 `LOOKALIKE` alerts in the range. Network mode has given 361. All network alerts are also standalone alerts. Both verifier operators have confirmed each one. The one standalone alert that network mode did not give is `red-web-pr-2997.corp.pre.k-cloud.io` for apple. After removing the hyphens, `kcloud` is one letter away from the token `icloud`. The engine does not remove hyphens, so no worker has reported this name. This is the hyphen-split difference that section 7 expects. There was no other difference.

Two tiles had capped matches. Network mode scanned them itself and found no further alert. It also reported that the two other pinned logs were not covered for each brand. This is due to the network only scanning Willow.

This run also shows what it costs to confirm. 186 out of 256 tiles had an alert for one of the six brands. So, the coordinator's verifier has re-scanned 205 tiles (80 %), where spot checks alone re-scan at most 64 tiles. Each verifier has downloaded about 75 MB and the five workers together about 185 MB. Most of this has come from facebook: 269 out of 271 alerts were names such as `facebook--account-verification.ph`, in 160 tiles. A brand under an active campaign costs much more to confirm than the 1 % section 4 estimated.

To reproduce (needs an evidence bundle that pins the live log, as for `scripts/ct-cost.sh`, and an idle machine, since worker nodes pause while the machine is busy):

```bash
scripts/brand-alerts-compare.sh letsencrypt-willow-2027h1 256 coinbase metamask binance facebook amazon apple
```

## 11. Measurements on a live log (step 5)

`scripts/brand-alerts-measure.sh` runs the local network on the live end of a log with one network-mode brand-watch for each brand. On 2026-12-11 it followed Let's Encrypt Willow 2027h1 for 2 hours. It was from 16:54 to 18:54 UTC. The network was the same as in section 10: a coordinator, 5 workers from 4 organisations, and one independent verifier. Each task has 8 tiles. The coordinator polled the log every 60 s. This is its default. Both verifier operators confirmed six brands: paypal, coinbase, binance, amazon, apple and facebook. Each brand-watch read the records of org-b (the independent verifier's organisation), its own records and the ones it got from the coordinator's organisation (org-a). The default `--min-confirming` of 2 was used.

The network has verified 5,846 tiles in 784 tasks. This is equal to 2,923 tiles per hour. The log has grown at the same rate so the network was keeping up with it. All tasks were verified with no fault and no gap. When the lag was reported by brand-watch each hour, the newest verified tile was 24 to 52 tiles behind the log's checkpoint.

| Brand | Alerts per hour | Tiles with a confirmed alert per hour | Log to alert, median / p90 / max | brand-watch download per day |
|---|---|---|---|---|
| paypal | 93.5 | 88.5 | 86 / 106 / 119 s | 1.6 GB |
| coinbase | 24.5 | 24.5 | 84 / 103 / 112 s | 0.9 GB |
| binance | 232.5 | 223.0 | 86 / 103 / 122 s | 3.0 GB |
| amazon | 519.9 | 441.4 | 87 / 106 / 126 s | 5.2 GB |
| apple | 197.5 | 187.0 | 90 / 105 / 120 s | 2.6 GB |
| facebook | 1,438.8 | 1,020.4 | 87 / 103 / 121 s | 11.0 GB |

The amount of time from the certificate's timestamp in the log to getting an alert has a median of 84 to 90 seconds for all brands. The longest wait was 126 seconds. This is due to the waits in between. The coordinator polls the log every 60 seconds. A task has a median time of 23 seconds from being issued to settled. The 90th percentile is 35 seconds. brand-watch reads the records every 30 seconds. For comparison, `ct watch` has a median of 10 seconds from log entry to scan (section 7).

141 tiles have had their matches capped in a record. This is 24 in 1,000 tiles. brand-watch has scanned each of these tiles itself for each brand. 28 alerts came from these scans and not from confirmed records: 27 for facebook and 1 for paypal. The capped tiles for coinbase were most of what brand-watch downloaded: 141 out of 193 tiles.

The subscriber downloaded between 18.7 and 28.8 GB per day depending on the brand. Most of it was its own verifier at 17.8 GB per day. This verifier confirmed all six brands. Thus, it has re-scanned 3,967 out of 5,846 tiles (68 %). Spot checks will only re-scan at most 2 tiles per task, which would be 1,568 tiles in this run. The coordinator's verifier has re-scanned 3,960 tiles and downloaded 18.1 GB per day. brand-watch has downloaded between 0.9 GB per day for coinbase and 11.0 GB per day for facebook. It downloads a data tile and its hash tiles for each tile with a confirmed alert and for each capped tile. The verifier on the same machine has already downloaded all the tiles with a confirmed alert. This is because it is one of the two confirming operators.

Scanning all the tiles of this log once would be about 26 GB per day. This is half the 52.0 GB per day that five workers downloaded together. This is because each tile goes to two workers. Therefore, network mode in this setup has not saved the subscriber any downloads. Section 4 estimated that the default logs would take 0.5 GB per day. This was made by counting only brand-watch and assuming 1 % of tiles. A subscriber whose verifier only confirms their brand would need to re-scan their spot checks and the tiles that have their brand. For coinbase, this would be at most about 28 % of the tiles, or about 7 GB per day. This number is estimated from the size of a tile and not measured.

Eight matches gave `not_confirmed` an hour after they were seen: 1 each for paypal, amazon and apple and 5 for facebook. All of them were in one task that the coordinator's verifier settled at 17:46 without log access. About 3 seconds after the coordinator had accepted a checkpoint of the log, the verifier got an older checkpoint. An older checkpoint will not extend the coordinator's head. Therefore, the verifier has refused it. After that, it did no spot check and confirmed nothing in this task. org-b is the only one that confirmed these matches. Two more tasks were also affected at 18:42. One got an older checkpoint and the other got a network error while proving that the checkpoint extends the head. The matches in these two tasks were still waiting for a second confirmation when the run ended. This is 3 out of 784 tasks. A standalone brand-watch would have alerted these certificates. org-b does not check against the coordinator's head so it settled all its tasks with log access. Since this run, the coordinator's verifier uses the head it accepted when the log returns an older checkpoint. This is only done as long as the head is within the age limit. A network error would still lead to a task being settled without log access.

To reproduce (needs an evidence bundle that pins the live log, as for `scripts/ct-cost.sh`, and an idle machine):

```bash
scripts/brand-alerts-measure.sh letsencrypt-willow-2027h1 7200 paypal coinbase binance amazon apple facebook
```

## 12. Decisions (step 6)

**The confirm list stays in each verifier's configuration.** The cost to confirm a brand varies depending on the brand. Section 11 shows that 0.8 % of all tiles had a confirmed alert for coinbase, 3.0 % for paypal, 6.4 % for apple, 7.6 % for binance, 15.1 % for amazon and 34.9 % for facebook. Together these six brands made each verifier re-scan 68 % of the tiles. With the list in the evidence, all verifiers would confirm all the listed brands. Each new brand would add its cost to all verifiers. A long list would cost about the same as a full re-scan. A subscriber would only save downloads if its own verifier confirms little more than its own brand (section 11: an estimated 7 GB per day for coinbase and about 26 GB for a full scan). The evidence format and all nodes would need to change together as well. Therefore, a subscriber would need to ask at least `min_confirming` verifier organisations to list its brand. This would need to be looked at again if multiple independent organisations are running verifiers and asking each one would be the difficult part.

**The engine change for hyphen-split names does not start yet.** In section 10 network mode missed 1 of 362 standalone alerts due to hyphens. The name `red-web-pr-2997.corp.pre.k-cloud.io` for apple looks like a company's own host and not phishing. A change would need a new `ENGINE_VERSION`. All nodes would need to upgrade together. The golden vectors would change and the numbers for the CT evaluation would no longer compare to new runs. Brand-watch already checks names without hyphens in standalone mode. This change should be made with the next engine change, or sooner if a hyphen-split phishing host is found that was missed by the network mode.
