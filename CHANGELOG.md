# Changelog

## Unreleased

### Added
- **`cybermesh brand-status`: is brand-watch still scanning?** brand-watch now writes `status.json`, with the position of each log and when its scan last moved on. `brand-status` reads it and exits with 1 if a log has not moved on for 30 minutes or is more than 3,000 tiles behind, whatever the cause. A log with a tile that cannot be fetched is reported, although its checkpoints are still accepted.
- **Service files for brand-watch.** Hardened systemd units (`cybermesh-brand-watch.service`, and a `cybermesh-brand-status` service and timer) and a macOS `launchd` daemon. [brand-watch.md](docs/brand-watch.md) has the install steps, also for a container.
- **`cybermesh doctor` checks the free disk space** of the state directory's file system: a warning under 1 GiB and a failure under 100 MiB (Linux and macOS).
- **Fuzzing of the classic CT log parsers.** The new target `ct_rfc6962` covers the JSON answers and the binary leaves of RFC 6962 logs, in the weekly fuzz run.
- **`brand-watch --log-contact EMAIL`** gives the operators of the CT logs an address to reach, in the `User-Agent` header. Some logs limit clients that give none. Nothing is sent by default, and a refusal with status 429 now says what it means. [brand-watch.md](docs/brand-watch.md)
- **A signed list of own certificates for `brand-watch`.** `cybermesh own-certs` signs the public key and the names of each certificate an organisation requests, with one key or k of n. With `brand-watch --own-certs`, a logged certificate for a watched domain that is not signed for within 15 minutes is reported as `UNAUTHORISED`, and `brand-digest` lists it first. Older lists are refused, and without a valid list nothing counts as signed for. It reports such certificates and does not prevent them. [brand-watch.md](docs/brand-watch.md#signed-list-of-own-certificates)
- **Signing for a certificate before it is requested.** `own-certs add --csr` signs for the key and names of a certificate request. With `brand-watch --own-certs-wait 0`, any other certificate is then reported without the 15 minutes of waiting.
- **`own-certs check-dns`: is the DNS still locked to the right certificate authority account?** The signed list can hold the CAA values that the DNS may have. `check-dns` validates the records with DNSSEC and exits with 1 if they allow anyone else. [brand-watch.md](docs/brand-watch.md#locking-the-dns-to-one-account)
- **`brand-watch --full-coverage`** follows every current log of 10 of the 11 log operators that browsers accept. Browsers ask for receipts from two operators, so each certificate that Chrome, Firefox or Safari accepts is then in a followed log, as long as the log publishes it. It downloads about 430 GB a day. At the start, and in `status.json` and `brand-status`, `brand-watch` now says for which operators it follows every log. [brand-watch.md](docs/brand-watch.md#full-coverage)
- **44 more static CT logs are listed**, and all that `brand-watch` knows can be named with `--log`, also the classic ones. `datasets/ct-logs/log-operators.json` gives the operator of each log that Chrome or Safari accept (lists of 2026-12-31 and 2027-01-01). Whoever passes the whole static list with `--logs` now follows all 55 logs in it: name the wanted ones with `--log`.

### Changed
- **`brand-watch` follows Geomys Trastevere and the 2028h2 shards by default too**, so that every current log of Let's Encrypt and Geomys is followed. Downloads grow from about 36 to between 45 and 50 GB a day. Shards that take only expired certificates are no longer followed. A run that is resumed starts the added logs at their current end.
- **`brand-watch` reads classic CT logs in parallel**, up to 8 blocks of 256 certificates at a time. One at a time it could not keep up with the large ones. After a refused request it waits 5 seconds before it asks that log again.
- **The systemd unit of `brand-watch` allows one full core** instead of a quarter. With `--full-coverage` the old limit slowed the scan down in 80 % of the scheduler's periods, although it needs only 18 % of a core on average. It still runs with low priority.
- **`brand-watch` checks every name of a certificate.** Names after the first 1,000 of one certificate were not checked, and an own name that is not a valid host name was left out. `ct watch` and the workers of a network keep the limit of 1,000.
- **`brand-watch` follows Geomys Tuscolo instead of Google ParcelYard by default.** In a sample of 2026-12-31, the new defaults saw 95 to 96 % of the certificates of the issuers that phishing hosts use, against 85 to 91 % before, with about 36 GB of downloads a day instead of 59. ParcelYard can still be named with `--log`. A run that is resumed after the update starts Tuscolo at its current end and stops following ParcelYard. Tuscolo limits clients that give no contact address: see `--log-contact`. [brand-watch.md](docs/brand-watch.md)
- **`brand-watch` and `brand-digest` find brands joined to other words.** Brands of 3 to 5 characters were found only as whole words, which was not documented: `asda-login.net`, but not `asdalogin.net`. Misspellings of longer brands were missed when joined to a word (`apypallogin.net`). Both are now found if the rest is made of words that phishing pages use. On phishing names not used to choose the rules, 32 short brands had 17 % more names flagged. A watch for a short brand may give more alerts than before. The engine and network mode are unchanged. [brand-watch.md](docs/brand-watch.md)
- **`brand-digest` counts own names on lookalike certificates.** If a certificate carries both a lookalike and a name under a watched domain, the own name is now also counted with the organisation's own certificates. The ranking is unchanged.

### Fixed
- **`brand-watch` no longer waits for a slow log to fill a block.** Logs are read in blocks of 256 certificates. In a log with little traffic, such as one for certificates that expire in 2028, a certificate could stay unread for days while `brand-status` said that the log was current. The entries of an unfinished block are now proven and checked after about 10 minutes.
- **A classic log that holds an entry twice no longer stops its own scan.** If the first entry of a block was a copy of an earlier one, the log gave the proof of the other copy, and the block was refused for ever. This happened in Cloudflare's Nimbus2027 on 2027-01-01. The proof is now asked for another entry of the same block, up to 8 of them, and is checked against the signed tree head as before. A block is still refused if all 8 of them are copies of entries in other blocks. Only classic logs were affected, and none of them is followed by default.
- **`brand-status` no longer claims full coverage while a log is not current.**
- **A classic log's block that fails its proof is downloaded again**, also by `ct watch`. It was kept in memory, so the scan of that log could not go on until a restart.
- **A conflicting CT result during finalisation is now proven.** CT tasks are finalised in the background. A second, different result for the same task from the same worker that arrived in that window was ignored. The coordinator now records it as equivocation, as it already did before and after the window.
- **The checkpoint fuzz target compiles again.** `ct_checkpoint` had not compiled since the `api` field was added to `CtLogInfo` on 2026-11-21, so the weekly fuzz run failed for that target and checkpoint parsing was not being fuzzed. After the fix, two runs of 5 minutes (about 10 million inputs, one seeded with a real checkpoint) found no crash. Every pull request now compiles all fuzz targets.

### Documentation
- **Correction: the comparison with phishunt was biased.** The CT evaluation said that phishunt caught 256 of the confirmed hosts and CyberMesh 80. Safe Browsing and PhishTank confirmations were read from phishunt's own feed, so phishunt counted as first on them by definition. On hosts confirmed by OpenPhish, which is independent, phishunt was earlier on 10 and CyberMesh on 40, of about 3,100. [ct-evaluation.md](docs/ct-evaluation.md) §8.1 has the details, and a breakdown of the phishing names that the engine misses.

### Security
- **`tiny_http` 0.12.2** fixes RUSTSEC-2026-0729 (header injection) and RUSTSEC-2026-0730 (request smuggling). In the `cybermesh` program only `cybermesh serve` uses it, a file server for local use. It never copies request data into a response header, does not forward requests, and does not use request bodies.

## v0.4.0 (2026-12-26, research pre-release)

Compatible with v0.3.x: the wire protocol, the evidence format and the engine (0.4.0) are unchanged. The new settings `[ct_expect]` and `confirm_brands` are optional, but a node older than v0.4.0 does not know them. The Trust Fabric crates are experimental and unaudited, are not part of the `cybermesh` program, and three of their known issues are open and Critical.

### Changed
- **Trust Fabric: pools that a restore can bring back undetected are test-only (experimental, unaudited).** `Witnessing::Unwitnessed` now exists only in `cybermesh-entropy`'s own tests and with its new `unprotected-pools` feature, which only the test dependencies of the entropy, transport and trust crates turn on; a crate that leaves the feature off cannot name it. A pool also refuses a `FileWitness` on its own file system (`EntropyError::WitnessOnPoolFileSystem`, by device; where the device cannot be read, or on platforms other than Unix, the witness is refused too), so a snapshot of one file system cannot take pool and witness together. A different device does not prove an independent one: btrfs subvolumes, ZFS datasets under a recursive snapshot, and APFS or LVM volumes of one container or disk have devices of their own and can be rolled back together. `FileWitness::open_on_pool_file_system`, behind the same feature, is for tests that keep both in temporary directories. The `Witness` trait's `lies_within` loses its default and a second required method, `shares_file_system_with`, is added: an implementation must answer both. Existing unwitnessed pools cannot be opened without the feature, and witnessed pools whose witness is on the pool's file system are refused. A rollback of a whole disk or virtual machine still takes the witness too, and known issues #1 and #2 stay open and Critical (`docs/trust-fabric/known-issues.md`).
- **Trust Fabric: every refusal of a handshake step is tested with the endpoint kept.** Seven new tests in `session/refusal_tests.rs` cover `Downgrade`, `OutOfStep`, both catch-up bounds and exhaustion at each step that can return them. Each checks that the endpoint comes back unsynced, that the refused step spent nothing (one test checks that a step failing after it spent the responder's hello keeps exactly that spent), that the next attempt needs a fresh sync, and, with the spend-log oracle, that no pad position is used twice afterwards. Test code only.

### Added
- **`cybermesh brand-digest`: brand-watch alerts grouped and ranked.** It lists the groups of alerts most likely to be phishing, with the reasons, and counts the organisation's own certificates and `.ph` names apart. The alerts file is not changed. Names with the same brand, lure words and suffix are one group, so that one campaign does not fill the list, and the digest always says how many groups of equal or higher priority are not shown. With an earlier way of grouping, in a test on a live log, 8.3 % of confirmed phishing hosts reached the top 10 of a day, against 0.6 % by risk score. The present grouping has no test score yet ([design-alert-ranking.md](docs/design-alert-ranking.md) sections 5 and 6).
- **The 2028h1 shards of Let's Encrypt Willow and Sycamore.** The static CT log list (`datasets/ct-logs/public-static-ct-logs.json`) now has the 2028h1 shards of Let's Encrypt Willow and Sycamore. These were taken from Google's CT log list v100.1. Both logs are qualified in that list. There is no 2028h1 shard of ParcelYard in Google's list yet. Without these shards, brand-watch would have missed new certificates in Willow and Sycamore from about September 2027. A run of 2 minutes on 2026-12-12 has verified the checkpoints and tiles of all eight default logs. No events were recorded. The new shards held about 4,200 entries each and did not grow over 4 minutes. Therefore, they add nothing to the cost so far.
- **Network-mode brand alerts measured on a live log.** `scripts/brand-alerts-measure.sh` runs a local network on the live end of a CT log for a set time. It runs one network-mode brand-watch for each brand. Network mode now writes `stats.jsonl` with one line for each poll: the bytes and requests sent to the CT logs so far, the tiles downloaded, the alerts, the matches waiting for confirmation and the records read. After 2 hours of running the Let's Encrypt Willow 2027h1 log with six different brands, an alert came a median of 84 to 90 s after the certificate's timestamp in the log. The subscriber has downloaded 18.7 to 28.8 GB per day. Most of it was used for its verifier that confirmed all six brands. About 26 GB per day is needed to scan all the tiles of the log once. 3 out of 784 tasks were settled by the coordinator's verifier without log access after the log returned an older checkpoint or a network error. Their matches were left with one confirmation. This is step 5 of the design for verified brand alerts and section 11 shows the results.
- **Network-mode brand-watch compared with standalone on a live log.** `scripts/brand-alerts-compare.sh` runs a local network and standalone brand-watch on the same range of a live CT log and compares their alerts certificate by certificate. Standalone gave 362 alerts from 256 tiles of Let's Encrypt Willow 2027h1 for 6 brands. The number of alerts from the network mode was 361. All network alerts were also present in the standalone version. Both verifier operators confirmed each one. The only difference was a name that matches apple only after removing its hyphens. The engine does not do this. Confirming the six brands made the coordinator's verifier re-scan 205 of the 256 tiles, mostly for one campaign of facebook lookalikes. This is step 4 of the design for verified brand alerts and section 10 shows the results.
- **Hidden CT matches measured over seeded runs.** A new test measures how often the verifier's spot checks catch workers that leave a match out of their results. This is on a task of 8 tiles with the default 2 spot checks. An operator that hid a match was caught in all runs. Two colluding operators that hid the only match of a tile were caught by one verifier in 13.0 % of 1,024 runs. The rule gives 1/8. The match survived two verifiers in 74.3 % of 1,024 runs, where the rule gives 76.6 %. A match was hidden in each of 10 tasks and two verifiers failed to find any of them in 6.6 % of 256 runs. The rule gives 6.9 %. A tile that is still reporting another match is caught more often. A tile that has another match for the hidden match's brand will be caught every time with `confirm_brands`. This is step 3 of the design for verified brand alerts. Section 5 of the design now shows these numbers.
- **`cybermesh brand-watch --records`: brand alerts from the network's verified records.** In this mode, brand-watch reads the signed CT verification records that the organisation's own verifier keeps. It does not need to scan all tiles. A certificate will be alerted if at least `--min-confirming` verifier operators have signed a `verified` record where its `tiles_rescanned` has the tile and its matches show its entry. The default is 2 and the node's own verifier is counted. The node will also download this one tile and prove it with a signed checkpoint. It will check that the pinned engine flags a name on the certificate for the brand. The brand comes from the pinned brand table and the command will not start for a domain that no brand in the table has. The alerts include the confirming operators and their record digests in the `confirmed_by` field. A record only counts if it is at most 30 days old and was signed for the engine and the evidence that this node pins. Matches that are not confirmed after `--confirm-wait-secs` (one hour by default) are written as events. Capped tiles and gaps in verified tiles are written as events too. It also shows the lag behind each log. In the case of the local demo network, both verifiers have confirmed `paypal` and the command has alerted 6 certificates for 8 confirmed matches due to some certificates having the same issuer and serial number in the mock log. Setting `--min-confirming 3` made it so that it alerted none and wrote 8 `not_confirmed` events. This is step 2 in the design for verified brand alerts. See [docs/brand-watch.md](docs/brand-watch.md).
- **Verifiers can confirm chosen brands (`confirm_brands`).** A new setting for the CT policy lists brands from the pinned brand table. The verifier re-scans each tile that has a match that its engine attributes to one of these brands, before it signs the record. Thus the tile is in `tiles_rescanned` and its matches are the verifier's own scan. Nothing is published due to this. A new engine function `Engine::brands_signalled` was added to name the brands in a name. It does not have the 200-character limit of a finding's detail, so it finds all the brands in a name and a name filled with other brands' tokens cannot hide a brand from the verifier. The engine's output is unchanged and the golden vectors still pass. A verifier or coordinator refuses to start if a name in `confirm_brands` is not in the brand table, and `cybermesh doctor` reports it as well. This is step 1 of the design for verified brand alerts ([docs/design-verified-brand-alerts.md](docs/design-verified-brand-alerts.md)).
- **`cybermesh brand-watch`: certificate alerts for one organisation.** The brand-watch command follows public CT logs and reports certificates for an organisation's own domains. It also reports certificates for lookalikes of these domains. No keys, evidence bundle or network membership are needed, and the brand is made with the domain option. Each certificate is reported once with its issuer, serial number and all the names it has, to standard output, to a JSON-lines file and optionally to a webhook. Names are also checked with the hyphens in their labels removed, so `acme-corp-login.net` is flagged for the token `acmecorp`. Webhook delivery runs on its own thread and never holds up the scan. Checkpoints and tiles are verified as in the ct watch command and these checks are now shared functions. A 90-second run for paypal.com on three live logs raised three alerts, and two of them were false alarms for the PayPay brand. See [docs/brand-watch.md](docs/brand-watch.md), including its limits: the default logs miss new certificates from about September 2027, and following them downloads about 45 GB a day.
- **The 2027h2 shards of three static CT logs.** The static CT log list (`datasets/ct-logs/public-static-ct-logs.json`) has now added the 2027h2 shards of Let's Encrypt Willow and Sycamore and Google ParcelYard, all taken from Google's CT log list v99.6. The brand-watch command would have missed most new certificates after about April 2027 if these logs were not added. A run of 2 minutes on 2026-12-10 has verified the checkpoints and tiles of all six default logs and recorded no events.
- **`[ct_expect]`: a verifier warns when a CT log it relies on is no longer tasked.** The verifier compares the head of each expected log, which it witnesses itself, with the tasks it has seen, and warns when the head is more than `max_lag_tiles` (1,024) ahead and no task has come for `max_idle_secs` (1,800). Its report shows the lag for each log. The defaults were not measured in a pilot ([ct-monitoring.md](docs/ct-monitoring.md) section 3).
- **Trust Fabric (experimental, unaudited, not part of the `cybermesh` program).** Library crates for secret sharing, one-time secret pools, a session transport, a trust policy, routing and private computation, with a simulator and TLA+, Lean, Tamarin and Kani models of parts of them. Known issues #1, #2 and #3 are open and Critical, so nothing should rely on these crates ([known-issues.md](docs/trust-fabric/known-issues.md)).
- **`cybermesh ct report` lists the tile gaps.** A coordinator decides which CT tiles are tasked, and a tile it never tasks leaves no record: a name that sits in it silently vanished from the report. The signed records already state each task's log and tile range, so the report now finds, per log, the runs of tiles between its verified ranges that no verified record covers, and says whether they have *no record* or only a *disputed or insufficient* one (`coverage.gaps` in the JSON, and a `gap:` line each in the text). Shown on the demo's four real signed records: with the record for tiles 2 and 3 removed, the report listed `demo-mock-log tiles 2..3`, and the lookalike name in them was the one missing from the findings. It finds holes between verified ranges only: tiles after a log's last verified tile are not listed, since records do not say how large the log was. Documented in `docs/ct-monitoring.md` §8 and threat model T15.

### Fixed
- **CT: a task is settled against the coordinator's head when the log serves an older checkpoint.** In follow mode the coordinator's verifier will fetch the log's checkpoint to settle a task. A proof will be made to check that this checkpoint is a continuation of the accepted head. A lagging mirror or CDN can send back a checkpoint older than the head. The proof then failed and the task was settled without any log access. Thus, it got no spot check and no confirmed brand. The poller already considers this checkpoint as stale. The verifier now uses the accepted head instead if it is within the age limit. In the 2-hour measurement in section 11 of the design for verified brand alerts this happened to 2 of 784 tasks. The 8 matches that ended as `not_confirmed` came from one of them. A network error in proving the checkpoint will still settle a task without log access.

## v0.3.7 (2026-11-24, research pre-release)

Compatible with v0.3.x: the wire protocol and the evidence format are unchanged. A worker's `status.json` and the verifier's and coordinator's reports gain a `manifest_expires_at` field (additive). The Linux binaries are built with a vendored `if-watch` (see below). **Not production-ready; no external audit.**

### Changed
- **`paste` is out of the build.** `paste` (RUSTSEC-2024-0436, unmaintained, a compile-time macro in the Linux graph only) was reached through `if-watch` 3.2.2. `if-watch` is now vendored in `vendor/if-watch/` with its Linux netlink dependencies on the 0.9 line (`netlink-packet-core` 0.9.0 and the matching crates), which do not need it: five version lines in its `Cargo.toml`, the same change as `libp2p/if-watch` PR #55, with every other file identical to upstream v3.2.2. The advisory ignore in `deny.toml` is removed, and `Cargo.lock` loses `paste` and `thiserror` 1.x and gains `zerocopy`. Tested on Linux x86_64 (the workspace builds, the network tests pass) and on macOS (all 272 tests). Remove the vendored copy when `if-watch` releases on the netlink 0.9 line: see `vendor/if-watch/VENDORED.md`.

### Added
- **A reminder in the node's log before its trust manifest expires.** A node accepts no work once its manifest has expired, and nothing said so beforehand. Worker, verifier and coordinator now log a warning every 6 hours from 7 days before the expiry, and an error every hour in the last day and once expired. Each message says how long is left, which file to replace, and that the replacement needs a higher sequence number and is loaded within a minute with no restart. A change of level logs at once, and a renewed manifest ends the reminders. The worker's `status.json` and the verifier's and coordinator's reports gain `manifest_expires_at`. `cybermesh doctor` uses the same thresholds. Tested by running a worker against manifests with 3 days and 12 hours left, and by renewing the manifest while it ran.
- **`cybermesh doctor`**, a read-only self-check of a worker, verifier or coordinator configuration before the node joins the network. One line per check, with the fix under each problem, and exit code 1 if anything fails (`--offline` skips the bootstrap probe, `--json` for scripts, `--role` if the kind cannot be guessed). It checks:
  - the key files (a key file other users can read is refused, as the node refuses it);
  - the governance root and the signed manifest (valid, for this network, time until expiry with a warning inside 7 days, a clock behind its issue time, not older than the manifest the node accepted last);
  - that each key is enrolled for its role and not revoked;
  - the evidence digests, the state directory, the listen ports and the control directory;
  - that each bootstrap address names a peer the manifest lists, and accepts a TCP connection.

  It verifies the manifest as the node does but does not record it. It does not check disk space or the network's clocks. See the operator guide §2 step 6 and §3.
- **macOS `launchd` daemons** for the worker and the verifier (`deploy/launchd/`), with install steps in the operator guide. They run as an unprivileged account at the lowest scheduling and disk priority, with private files, no core dumps and 1,024 open files, restarting after a crash but not after a clean exit. macOS has no cgroups, so there is no hard CPU or memory cap and no filesystem sandbox: the node's own governor keeps its budgets. Tested by loading the worker's plist as a user LaunchAgent (with the account and paths changed) and checking the priority, limits, umask, log, restart after `kill -9`, no restart after a clean exit, and `launchctl bootout`. **Not tested:** installing as a system daemon under a dedicated account, which needs administrator rights.
- **OpenTimestamps compatibility checked against the reference client.** On 2026-11-22 `cybermesh anchor commit --adapter ots` stamped a checkpoint with the public calendars, and the reference `ots info` (opentimestamps-client 0.8.0) read the proof: its file hash equals the commitment and it shows the three pending attestations. In the other direction, a proof made by `ots stamp` is parsed and verified by CyberMesh. Both are kept as offline test vectors, and CyberMesh writes its own proof back byte for byte. Upgrading to a Bitcoin attestation was not checked. See [docs/blockchain.md](docs/blockchain.md) §2.2.

## v0.3.6 (2026-11-22, research pre-release)

Compatible with v0.3.x. No evidence format change. Fixes two faults found by following two real classic CT logs, which matter to anyone who pins a classic log (none is pinned by default). **Not production-ready; no external audit.**

### Fixed
- **Classic logs: a tree head up to 24 hours old is accepted, not one hour.** A classic RFC 6962 log only has to sign a head once per maximum merge delay (24 hours), and real ones sign far less often than static logs: Cloudflare Nimbus2026 went more than an hour between heads, so a follower refused it as stale (`checkpoint_refused`) for the rest of that time. The limit is now chosen by the log's API (one hour for static logs, as before) in the coordinator, the witness code and `ct watch`. Each followed head must still be proven to extend the last. No evidence format change.
- **Classic logs: downloaded bytes counted only a third of the download.** A classic log's `get-entries` answer also carries each entry's certificate chain, and only the leaves were counted. The CLI reported too little, and a worker's bandwidth cap (`ct_fetch_kib_per_sec`) paced it about three times too fast. Real logs send about 6 KiB per entry (decoded), against about 1.5 KiB for a static log, so classic logs cost about four times the bandwidth per entry: now documented ([docs/ct-monitoring.md](docs/ct-monitoring.md) §8). Found by following two real classic logs for ten minutes. Static logs were not affected, and v0.3.5 pins no classic log by default.

### Security
- **`url` updated to 2.5.9 for RUSTSEC-2026-0592** (stack overflow in `Url::origin()` on nested `blob:` URLs), found by `cargo-deny`. `url` is a transitive dependency (libp2p DNS resolution, `ureq`), and nothing in CyberMesh calls `Url::origin()` on untrusted URLs. Lockfile only.

## v0.3.5 (2026-11-21, research pre-release)

Compatible with v0.3.x. Evidence without `api` (static CT logs) and its pins are unchanged, and verifiers publish late-equivocation proofs on the existing `faults` topic. Nodes that share tasks need the same evidence bundle, as before. **Not production-ready; no external audit.**

### Added
- **The 17 usable classic CT logs are listed** in `datasets/ct-logs/public-rfc6962-ct-logs.json` (DigiCert, Cloudflare, Sectigo, TrustAsia; keys from Google's CT log list v98.2). Checked against the live logs on 2026-11-21: all 17 signed tree heads verify through `cybermesh ct checkpoint`, and two newest tiles of each scan with 0 unparsed certificates and proven roots for 16 of them. Sectigo Tiger2026h2 serves its newest ~1,000 entries late, so tiles that close to its head are unavailable until it does. A test checks that every listed log is valid evidence with a usable key.
- **Nodes and the CLI use classic RFC 6962 logs.** A `ct-logs` evidence entry with `"api": "rfc6962"` names a classic log by its API prefix. Workers scan its tiles, verifiers and the coordinator prove tile roots with audit paths, the coordinator follows it, and verifiers witness it, as for static logs. Evidence without `api` (static logs) and its pins are unchanged. Tested end to end over libp2p: scanning, an independent verifier catching a lying worker against the log, and following and witnessing a growing log. See [docs/ct-monitoring.md](docs/ct-monitoring.md) §8.
- **The CT library reads classic RFC 6962 logs.** DigiCert, Cloudflare and Sectigo run classic logs (17 usable on 2026-11-21, against 63 static ones). The new `rfc6962` module presents such a log like a static one:
  - the signed tree head becomes a checkpoint that the existing verifier checks unchanged;
  - 256 entries fetched with `get-entries` form a tile that is scanned as before;
  - a tile's root is proven against the signed root with one `get-proof-by-hash` audit path: its first eight hashes must rebuild the tile root from the entries received, so every entry and its position are bound;
  - consistency between checkpoints comes from `get-sth-consistency`, including the prefix root a split-view proof needs.

  An in-memory mock classic log is included for tests.
- **Independent verifiers prove late equivocation.** A verifier keeps the signed task and the accepted results of tasks it has settled (up to 32 MiB, oldest dropped first). If a worker whose result it accepted later sends a signed result that asserts something else, the verifier quarantines the worker locally and publishes a fault proof on `faults`, which the coordinator confirms from the signatures. The same answer signed again is not equivocation. Reports gain `late_faults`. See [docs/protocol.md](docs/protocol.md) §8 and threat model T30.

### Changed
- **README.** The opening describes CyberMesh as a decentralised computing and resilience network, with the current implementation (a research MVP for cybersecurity computation, CT monitoring, independent verification and signed threat intelligence) stated separately from future development.

## v0.3.4 (2026-11-21, research pre-release)

Compatible with v0.3.x. Verifiers publish fault proofs on a new `faults` gossip topic that only the coordinator subscribes to; older nodes ignore it. This release narrows what `Reject` means (provable misbehaviour only) and what equivocation means (two different answers), so nodes on different versions may disagree on edge cases. **Not production-ready; no external audit.**

### Added
- **The coordinator acts on faults that independent verifiers prove.** An independent verifier can catch a worker the coordinator missed, because its CT spot checks use its own secret seed.
  - The verifier now publishes a fault proof on a new `faults` gossip topic. The proof carries the issuer-signed task and the worker's own signed results.
  - The coordinator re-checks each proof before quarantining the worker: from the signatures for equivocation and mismatched results, by its own recomputation for domain tasks, and by re-scanning log-proven tiles for CT tasks.
  - A false or undecidable claim changes nothing. Neither does a CT claim about a log proven to show a split view.
  - Checks are bounded: two at a time, 120 s of log access each, and eight queued per reporter, with reporters taking turns.
  - Reports gain the proof counters, and confirmed proofs are kept in `state_dir/faults/`.
  - See [docs/protocol.md](docs/protocol.md) §8 and threat model T30.
- **Penalty-only peer scoring.** A message the application `Reject`s now counts against its **author**, never against the peers that relayed it.
  - One invalid message is tolerated, so a false positive costs an honest node nothing.
  - About two within ten minutes take the author out of the mesh and stop gossip with it.
  - About three graylist it: everything it authors is dropped, whichever peer relays it, until its count decays (it halves every 10 minutes).
  - Nothing can be earned, so good behaviour cannot be banked against attacks.
  - Reports include `net_penalised_peers`.

  See [docs/protocol.md](docs/protocol.md) §8 and threat model T29.

### Changed
- **Ownership.** CyberMesh is copyright 2026 VaultBytes Innovations Ltd. A `NOTICE` file states this, as do the README, the crates' `authors` field and the browser extension package. The licence remains Apache-2.0.
- **`Reject` now means proof of misbehaviour, and only that.** It is reserved for what no software version, manifest timing or clock can explain:
  - a signature by an enrolled key that does not verify (now reported as a bad signature, not as an unknown signer);
  - a payload claiming an identity other than its signer;
  - another network;
  - results from unassigned or faulted workers;
  - proven faults;
  - records naming an enrolled verifier that did not sign them.

  Now `Ignore`d:
  - expired or future-dated messages;
  - signers, roles, assignees or operators a lagging manifest does not have yet (new `ProtocolError::ManifestMismatch`);
  - bytes this version cannot decode, or limits it does not allow;
  - results that are late, for another attempt or task payload, or computed with another engine or evidence;
  - unusable witness cosignatures;
  - messages from authors outside the receiver's allowlist.

  `ProtocolError::proves_misbehaviour` decides. `SubmitOutcome::Rejected` carries a `Rejection { reason, misbehaviour }`, and rejected results are still listed in verification records as before.
- **Equivocation means two different answers.** Two signed results from one worker for one task are equivocation only if they assert different things (their `assessments_digest`, or `tiles_digest` for CT, differ). The same answer signed again, for example by a worker re-running a task after a restart, is now a duplicate. This applies within a task and after settlement.

## v0.3.3 (2026-11-21, research pre-release)

Compatible with v0.3.x. The wire protocol is unchanged, apart from a new `checkpoints` gossip topic that only nodes witnessing CT logs subscribe to; others ignore it. The demo evidence bundle changes (brand list and hosting platforms), so nodes that share tasks need the same bundle. **Not production-ready; no external audit.**

### Added
- **CT log witnessing: split views are caught between organisations.** A log could show different organisations different trees, each consistent on its own; one organisation cannot see that alone.
  - Verifiers now witness logs. Each polls a log's checkpoint, accepts it only if signed, fresh and consistent with its previous one, cosigns it (C2SP `cosignature/v1`, Ed25519) and publishes it on a new `checkpoints` gossip topic.
  - Each witness compares the others' checkpoints with its own view, using hash tiles authenticated against its own signed checkpoint. Two checkpoints the log signed that cannot belong to one append-only log are written to `state_dir/ct-split-views/` as a proof anyone can check offline: `cybermesh ct verify-split-view`.
  - The log is then no longer relied on: following halts, and its CT tasks are settled without log access.
  - The coordinator witnesses its followed log by default (`[ct] witness`). Independent verifiers opt in with `[ct_witness] logs = [...]`.
  - Threat model T28; [docs/ct-monitoring.md](docs/ct-monitoring.md) §3. Wire-compatible: nodes that do not witness ignore the new topic.
- `cybermesh evidence suggest-owned-domains` finds domains that brand owners run themselves among the names a `ct watch` run flagged, so they can be added to the brand's `legitimate` list.
  - It uses the shared-certificate rule of CT evaluation revision 1, counting each certificate once however often it was logged or reissued.
  - It never suggests a hosting platform or a multi-tenant service.
  - It reports input it could not read and refuses a run without name segments.
  - It only reports. `--write-brands` writes an extended brand list for review, and outputs inside the evidence or run directory are refused.

  See [docs/ct-monitoring.md](docs/ct-monitoring.md) §7.

### Changed
- **Demo evidence** (sources dated 2026-11-20).
  - `brands.json` adds 13 brand-owned domains that the command found in days 1–2 of the CT evaluation: six for Amazon (including `amazonaws.com.cn` and `amazon.dev`), three for Microsoft (including `microsoft-int.com`), two for Netflix, `jpmchase.net` for Chase and `cpdomaintest.in` for Adobe. Re-scored on those days, the list flags 73.5 % fewer names at warn level than v0.3.2's (87,700 instead of 330,621), with no detection lost ([docs/ct-monitoring.md](docs/ct-monitoring.md) §7).
  - `hosting-platforms.txt` adds `onmicrosoft.com`, `nip.io` and `sslip.io`, where names belong to customers.
  - The bundle's pins change, so nodes that share tasks need the same bundle. The running CT evaluation is unaffected: it is scored with the bundle it started with and with the frozen revision 1.

### Fixed
- `docs/ct-evaluation.md` §5.1 gave log-entry counts as certificate counts for the revision 1 domains. A correction note gives the distinct certificates, from 1 to 10 per domain. The rule needs one, so the selection is unchanged.

## v0.3.2 (2026-11-20, research pre-release)

Compatible with v0.3.x: the wire protocol and evidence formats are unchanged. Host names in peer addresses are a node-local configuration option, and nodes on v0.3.1 still interoperate but need IP addresses. **Not production-ready; no external audit.**

### Added
- **CT evaluation, revision 1 frozen** ([docs/ct-evaluation.md](docs/ct-evaluation.md) §5.1).
  - Six brand-owned domains were added to the brand lists, chosen from the dev window by a shared-certificate rule. On days 1–2 this gives 73 % fewer warn-level flags with no detection lost. The frozen list is in `docs/evaluation-results/ct-eval-rev1-brands.json`.
  - The dev-window (days 1–2) results and an analysis of the misses are in §8.1.
  - `ct evaluate` also reports observability and recall for hosts whose own name appears in a certificate. This is an added breakdown: a host covered only by a wildcard certificate can't be flagged from CT.
- **Host names in peer addresses.** Bootstrap addresses can name a peer by host name (`/dns4/`, `/dns6/`, `/dns/`), resolved with the system resolver. Only a node's own configured addresses are ever dialled, and the peer id in the address is authenticated by the Noise handshake, so a spoofed DNS answer can only make the dial fail (threat model T27). This uses libp2p's `dns` feature, which adds `hickory-resolver`.
- **Pilot kit for participating organisations.**
  - [docs/pilot.md](docs/pilot.md): the invitation, covering goals, roles, resources, timeline and what participants accept.
  - [docs/node-risk.md](docs/node-risk.md): a page for security teams on what a node contacts, holds and can be made to do, and how to stop it.
  - `deploy/systemd/cybermesh-verifier.service`: a hardened unit for independent verifiers.
  - The operator guide now starts from a verified release binary.

### Fixed
- `ct evaluate`: the tile and entry counts of a window now count only polls inside it; before, they covered the whole run so far. The whole-run totals are reported separately.
- The Linux binaries need glibc 2.34 or later (Ubuntu 22.04 included), not 2.36 as `docs/build-integrity.md` said.

## v0.3.1 (2026-11-20, research pre-release)

Compatible with v0.3.0: the wire protocol and evidence formats are unchanged, and resource reports only gain fields. It is the first release whose binaries are built reproducibly and attested in CI. **Not production-ready; no external audit.**

### Added
- **Build integrity.**
  - `.github/workflows/release.yml` builds the release binaries (Linux x86-64 and arm64 in the pinned Rust image, macOS arm64) twice each, on separate runners, and fails unless both copies are identical.
  - On a version tag it creates a SLSA build provenance attestation (GitHub artifact attestations, Sigstore) for the binaries and the SBOM, and attaches binaries, `SHA256SUMS`, SBOM and attestation bundle to a draft release.
  - `scripts/build-release.sh [--docker]` is the build both CI and anyone rebuilding a release use.
  - The verification procedure is in [docs/build-integrity.md](docs/build-integrity.md).
- **Live CT detection evaluation harness.**
  - `cybermesh ct watch` follows live static CT logs in one process, with verified checkpoints, consistency proofs and proven tile roots, and never skips a tile. It records every certificate name and every brand signal, with the log's timestamp and the time it was scanned. It is the single-server baseline for the cost of decentralisation, too.
  - `scripts/ct-eval.sh` runs it for a fixed window, takes hourly phishunt snapshots and resumes after a reboot.
  - The method, fixed before any results, is in [docs/ct-evaluation.md](docs/ct-evaluation.md).
- `cybermesh_ct::names::certificate_dns_names`: names with their wildcard flag (`certificate_names` is unchanged).
- `cybermesh ct evaluate` scores a run against confirmed phishing. It reports recall at three flag levels with Wilson intervals, lead time per source, a precision floor, a stratified false-alarm sample and a comparison with phishunt. `scripts/ct-eval.sh history` exports the OpenPhish git history as snapshots.
- `scripts/ct-cost.sh` measures the cost of decentralisation by scanning one fixed range of a live log in one process (`ct watch --end-tile`) and with a local network. The first results are in [docs/ct-evaluation.md](docs/ct-evaluation.md) §8.2: about 2.5× the download and 3.5× the CPU of one process (5.4× on a busier machine), with every task verified by two organisations.
- Coordinator and verifier reports and worker status now include `cpu_ms`, `ct_http_bytes` and `ct_http_requests`.

### Fixed
- Test harness: worker statuses were collected one at a time with a 10 s timeout, and a worker still stopping was silently left out. That made `full_pipeline_over_libp2p` fail on a slow CI runner. Now all workers are stopped first, every status is required, and a worker that does not stop fails the test with its name.
- **Review of `ct evaluate` before any result was computed:**
  - The phishunt comparison uses CyberMesh's log time, as pre-registered. Scan time is reported separately.
  - Each flag level keeps its own earliest time.
  - Downtime includes time before a log's first poll and after its last, clipped to the window.
  - Unreadable lines and truncated segments are counted instead of dropped or fatal.
  - Truncated feed snapshots drop their partial last line, and interrupted exports (`*.tmp`) are ignored.
  - Parser fixes: the `+00` zone, real month lengths, a scheme only at the start of a URL, the UTF-8 BOM.
  - New: `--rescore-evidence` re-assesses the stored names with a revised engine (§5), reading segments in parallel (`--threads`), and the "caught by CyberMesh only, phishunt only, both, neither" table.
  - Brands and codes are stored compactly.
- **`scripts/ct-cost.sh`:**
  - Every patch of the generated coordinator config is checked.
  - Workers are stopped cleanly, so their final figures are read.
  - The one-process side uses the same HTTP-level counters as the network.
- **`scripts/ct-eval.sh history`** fails loudly on a bad export and no longer fetches the unused phishunt mirror.
- `cybermesh ct report` counted a certificate twice for a brand named twice in one assessment.

## v0.3.0 (2026-11-18, research pre-release)

The wire protocol is unchanged, but the `ct-logs` evidence format is not compatible with v0.2.x: each log now needs `origin` and `public_key`. Nodes that run CT tasks must upgrade together and switch to a new evidence bundle. Deployments without a `ct-logs` source are unaffected. **Not production-ready; no external audit.**

### Added
- **CT follow mode** (`[ct] follow = true`). The coordinator tails a log as it grows:
  - it polls the checkpoint and accepts only a fresh, pinned-key-signed checkpoint that provably extends the previous one (an RFC 6962 consistency proof from the log's hash tiles);
  - it schedules newly completed tiles, with a per-poll cap and backlog limit;
  - it resumes after a restart from `ct-follow.json` (last signed head and a settled low-water mark);
  - it counts rewritten-history checkpoints (`ct_log_inconsistencies`) and does not follow them, halting after 3 in a row (`ct_follow_halted`; `coordinator run` then exits with an error);
  - only verified tiles advance the resume point, and given-up batches are retried;
  - `cybermesh ct follow-reset` clears the saved head while keeping the resume point.
- `TileAuthenticator::prove_extends`; `MockLog::extend` and `serve_shared`, so a mock log can grow while served; `cybermesh dev mock-ct-log --grow-tiles/--grow-every-secs/--max-tiles`. The local demo's coordinator now follows a growing mock log.
- **CT checkpoints are verified and tile roots are proven.**
  - `ct-logs` evidence now pins each log's `origin` and `public_key` (ECDSA P-256 SPKI). Real keys come from Google's CT log list v3.
  - The verifier accepts a checkpoint only with a valid RFC 6962 note signature by the pinned key.
  - It proves every tile root it relies on against the signed root, through hash tiles at all levels.
  - Hash tiles that contradict the signed checkpoint dispute the task without faulting anyone. A checkpoint that does not verify means no log access.
  - `ct checkpoint` and `ct scan` verify and prove too.
  - Validated against real Let's Encrypt and Google logs.
- `ct_checkpoint` fuzz target.

### Security
- Fixes from an internal review of checkpoint verification ([docs/security-review.md](docs/security-review.md), sixth pass):
  - tiles without a proven root leave the task `insufficient`, and their rescans are never evidence against workers;
  - stale (more than an hour old) or future-dated checkpoints are refused;
  - full-tile fallback for deleted partial tiles;
  - only a hash mismatch counts as a log contradiction;
  - malformed signature lines under the pinned name reject the note;
  - the demonstration key is refused outside loopback test logs.

### Changed
- `TileSource::hash_tile(level, …)` replaces `level1_tile`. The unauthenticated `tile_root` helper is removed (use `proof::TileAuthenticator`).
- The mock CT log signs its checkpoints with a fixed public demonstration key and serves hash tiles at every level.

## v0.2.2 (2026-11-17, research pre-release)

Wire-compatible with v0.2.x: nodes without record distribution ignore the new `records` topic. **Not production-ready; no external audit.**

### Added
- **Verification records are distributed over the network.**
  - Verifiers publish every record they sign on a new `records` gossip topic and store the others' in `received-records/`.
  - Received records are authenticated as release builders do. The store is bounded and deduplicated, and refuses future-dated, stale and own records. Recent records are re-published so briefly disconnected peers catch up.
  - Each organisation's release signer can now build from its own node alone: `--records state/records --records state/received-records`.
  - Both demos show it: release signers no longer read another organisation's state.
- `records_wait_secs`: with `exit_when_done` or `idle_exit`, a node waits (bounded) for the other verifiers' records of the tasks it settled.

### Changed
- `cybermesh release build` and the nodes share one record check (`cybermesh_verifier::verify_record_envelope`). `persist_record` returns the signed envelope as well.
- `cybermesh release build` skips, and names, record files that do not verify against the build-time manifest. `--strict` restores aborting on them.

### Security
- Fixes from an internal review of record distribution ([docs/security-review.md](docs/security-review.md), fifth pass):
  - byte and per-operator quotas;
  - normalised storage, so re-wrapped envelopes cannot inflate it;
  - pruning by age, and a re-check on every manifest update;
  - no penalties for non-provable failures;
  - a per-tick publish limit and a typed duplicate error;
  - re-publication after a restart.

## v0.2.1 (2026-11-17, research pre-release)

Demo changes only; wire-compatible with v0.2.0. **Not production-ready; no external audit.**

### Added
- The Docker Compose demo runs organisation B's independent verifier in its own hardened container, with only its own key and its own state. The manifest requires `min_verifiers = 2`, and the release containers show the quorum check: the coordinator's records alone publish nothing. Both signers then build from both verifiers' records.

### Changed
- `cybermesh demo init --independent-verifiers` defaults to 1 in both local and docker modes. Docker mode supports 0 or 1.

## v0.2.0 (2026-11-17, research pre-release)

**Not production-ready; no external audit.** v0.1.0 and v0.2.0 nodes cannot interoperate (wire-format changes below).

### Added
- `ct-shard-scan` task type: distributed Certificate Transparency monitoring of static CT API logs. It is opt-in per operator, reaches only pinned log endpoints, verifies against the logs' level-1 hash tiles with spot checks and confirm-before-publish, and produces an investigation report (`cybermesh ct report`). Publishing CT findings as warnings is opt-in and capped at `warn`.
- `cybermesh ct checkpoint|scan|report`, `cybermesh dev mock-ct-log`, and CT in the local demo.
- Persisted manifest state, so a restart cannot roll a node back to an older manifest.
- `ct_tile` fuzz target.
- Optional `min_sequence` in the governance root: a floor for manifest sequences, also for nodes without stored state.
- `cybermesh ct report` output now has a `coverage` section listing truncated and log-inconsistent tiles.

- **Independent verifiers** (`cybermesh verifier run`). Other organisations follow tasks and results, recompute with their own engine, evidence, CT log access and spot-check seed, and sign their own records. With the new manifest field `min_verifiers`, a release lists a domain only if that many distinct verifier operators agree, and `block` only if that many say `block`. `release build` takes one `--records` directory per verifier and checks each record's named verifier against its signer and the manifest. The local demo runs a verifier at organisation B with `min_verifiers = 2`.

### Changed
- `VerificationRecord` carries `verifier: {key, operator}` in its signed payload. `BuildParams` has `min_verifiers`.
- Coordinator `start_after_workers`: issue nothing until that many workers are live (fallback: `abandon_after`). The test harness and the demo wait for all their workers, which fixes flaky adversarial network tests in CI where the simulated adversary was never assigned a task.
- Engine 0.4.0: plain truncations of brand tokens are no longer lookalikes. This came from real CT false positives.
- Heartbeats carry `capabilities`, and verification records carry an optional `ct` section. This is a wire-format change: v0.1.0 nodes cannot interoperate with v0.2.0 nodes.
- `ENGINE_VERSION` now records the pinned `x509-parser` version (`0.4.0+psl.2.1.255+idna.1.1.0+x509.0.18.1`).

### Security
- Fixes from an internal review of the CT code ([docs/security-review.md](docs/security-review.md), third pass):
  - match caps chosen by risk;
  - results that always fit one message (16 tiles per task);
  - a names digest in every tile result;
  - two spot checks, one biased to tiles with matches;
  - CT scans and CT verification moved off the event loops;
  - stricter HTTP and log URL handling;
  - no faults when a log is itself inconsistent;
  - required `leaf_index`;
  - `x509-parser` pinned.
- Fixes from an internal review of the independent-verifier code ([docs/security-review.md](docs/security-review.md), fourth pass):
  - only recomputed records count towards a quorum of 2 or more;
  - bounded verifier state (followed tasks, early results by count, bytes and worker; settled tasks; accepted-only replay entries);
  - tasks keyed by digest against id squatting;
  - `release build` honours the governance root's `min_sequence`.

## v0.1.0 (research MVP)

First public version. **Not production-ready; no external audit.**

### Added
- Deterministic `DomainRiskAssessment` engine (lexical, brand, homograph and feed signals)
  with pinned evidence bundles and golden vectors.
- Versioned wire protocol over DSSE envelopes with canonical JSON, a governance-signed
  trust manifest, a replay cache and rate limiting.
- Permissioned libp2p gossipsub network: Noise, allowlist, manual validation,
  author-bound message ids, bounded queues.
- Worker runtime with a cooperative resource governor (CPU, memory, load, working hours,
  bandwidth, PAUSE/STOP controls), a hardened systemd unit and a Docker image.
- Coordinator that assigns tasks across distinct operators, recomputes results, detects
  faults (including late equivocation), quarantines workers and reassigns tasks.
- Deterministic, k-of-n distinct-operator co-signed releases with anti-rollback, appeals
  and corrections, and rollback.
- RFC 9162 transparency log, a local test chain and an OpenTimestamps adapter, all optional
  and off the protection path.
- Chromium MV3 browser extension with offline verification, advisory warnings, opt-in strict
  blocking and false-positive reporting.
- End-to-end, adversarial and performance tests over real libp2p; fuzz targets; CI with
  cargo-deny, gitleaks and SBOM.
- Temporal evaluation on public data and documentation (architecture, protocol, threat
  model, privacy, anchoring, evaluation, operator guide, roadmap).

### Release criteria for v0.1.0
- All CI gates green on `main`.
- Internal security review: all HIGH and MEDIUM findings fixed with regression tests.
- Evaluation published with its limitations.
