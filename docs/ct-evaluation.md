# CT detection evaluation

> **Status.** The method below was fixed on 2026-11-18, before any results were examined. Results go in §8 once the run ends, and any change to the method will be listed there with its reason.

**Questions.**

1. Does CyberMesh's CT monitoring flag phishing domains **before** independent services confirm them, and how many does it catch?
2. How many of its flags are false alarms?
3. What does distributing the work across a CyberMesh network cost, compared with one server (§6)?

The [general evaluation](evaluation.md) found that the lexical engine catches 4.7 % of unseen phishing domains. That figure is for domain names from a phishing list. This evaluation measures the CT path on live certificates, against confirmations that arrive later.

## 1. Setup

| Item | Value |
|---|---|
| CT logs | Let's Encrypt Willow 2027h1, Let's Encrypt Sycamore 2027h1, Google ParcelYard 2027h1 (static CT, about 230–260 new entries per second each) |
| CT window | 7 days from the start recorded in `runs.jsonl` (UTC). Feed snapshots continue for 3 more days. |
| Tool | `cybermesh ct watch`: one process. Every checkpoint is verified against the pinned key, must be fresh and must extend the previous one; every tile root is proven. Every certificate name is stored. |
| Engine | `ENGINE_VERSION` 0.4.0, unchanged during the run |
| Evidence | 37 protected brands; Majestic top-10,000 popularity list; hosting-platform list; reference feed = `Phishing.Database` snapshot of 2026-07-29 (385,529 domains). Digests are pinned in `runs.jsonl`. |
| Machine | Azure `Standard_B2als_v2` (Sweden Central), Ubuntu 24.04, started with `scripts/ct-eval.sh start` |

The watcher flags exactly the names that the network's `ct-shard-scan` task flags, without that task's per-tile caps (a unit test checks this). There are three flag levels:

- **signal**: any brand-signal finding (impersonation, lookalike, IDN homograph). These go to the investigation report.
- **warn**: verdict `suspicious` or `malicious`, which is what an advisory warning would be based on.
- **block**: verdict `malicious`.

## 2. Ground truth: independently confirmed phishing

A hostname is **confirmed** when an independent source lists it.

**Primary sources:**

- **OpenPhish community feed.** Its public git history (`openphish/public_feed`) updates every 12 hours. The confirmation time is the first commit that lists a URL on the host.
- **Google Safe Browsing or PhishTank**, as reported in phishunt.io's hourly feed (`malicious_google`, `malicious_phishtank`). The confirmation time is the first hourly snapshot that shows the flag.

**Secondary (broader) sources** add phishunt's `malicious_urlscan`, `malicious_tweetfeed` and `malicious_openphish` flags. (Clarified on 2026-11-19, before any detection result was examined: phishunt's own OpenPhish flag may reflect OpenPhish's commercial feed, so it is secondary; the primary OpenPhish source is the community feed's git history.)

**Not ground truth:**

- A phishunt listing on its own. phishunt finds candidates in CT logs itself and publishes them "without third-party confirmation". Using it as ground truth would score one CT lookalike detector against another.
- phishunt is used instead as a **peer baseline** (§4).

**Confirmation times are upper bounds.** A source knew at least that early. The resolution is 12 hours for OpenPhish. For the phishunt flags it is about an hour, plus phishunt's own re-check interval (6 hours for active sites).

**Recall window.** Only hosts first confirmed between start + 24 h and the end of the feed snapshots count. The 24-hour burn-in excludes most phishing whose certificate was issued before the run.

## 3. Matching

- Hosts come from the confirmed URLs, normalised with the engine's `normalize_domain`.
- **CT entry.** A host *h* matches an entry if the entry lists *h*, or lists a wildcard `*.w` with *h* = `label.w`.
- **Detection.** The flagged name must be *h* (or a wildcard covering it), in an entry whose log timestamp is before *h*'s confirmation time.
- **Secondary level.** The same, by registrable domain (Public Suffix List, as the engine uses).

## 4. Metrics

All proportions are reported with 95 % Wilson intervals.

- **Observability.** The share of confirmed hosts that have a matching entry in the three logs, with a log timestamp between the start and the confirmation. Phishing on hosting platforms or compromised sites often has no certificate naming the phishing host, so this bounds what any CT monitor can catch.
  - *Breakdown added on 2026-11-20, after the dev-window analysis and before any test-window result.* The report also gives observability and recall for hosts whose own name appears in a certificate. A host covered only by a wildcard certificate for its parent counts as visible under §3, but its name never appears in CT, so no name-based monitor can flag it from there. The pre-registered metrics are unchanged; this is an extra breakdown of them.
- **Recall.** Among observable confirmed hosts, the share flagged before confirmation, at each flag level.
- **Lead time.** The confirmation time minus the log timestamp of the earliest flagged entry: median and quartiles, per source.
- **Detection latency, reported separately.** The scan time minus the log timestamp. This is the operational delay: it includes the time for a 256-entry tile to fill and the poll interval. Gaps while the watcher was down are reported, not hidden.
- **Precision (a lower bound).** Distinct hosts flagged at warn level, with a log timestamp inside the CT window, that a primary source confirms by the end of the feed snapshots. Feeds miss most phishing, so this is a floor, not an estimate.
- **What the false alarms are.**
  - A random sample of 200 unconfirmed warn-level hosts, stratified by brand, is labelled by hand as:
    - brand-owned infrastructure;
    - other legitimate;
    - unknown;
    - likely phishing.
  - Labels come only from the name and from public, non-contact sources: documented brand-owned domains, Majestic rank and CT history.
  - No DNS lookups or HTTP requests are made to the hosts. CyberMesh never contacts suspicious hosts.
- **Comparison with phishunt**, an existing free CT-based detector:
  - the overlap between the hosts each flags;
  - for hosts both flag, CyberMesh's log timestamp against phishunt's `first_seen`;
  - confirmed hosts that one catches and the other misses.

### 4.1 Labelling protocol for the false-alarm sample

*Written on 2026-11-26, before the test-window sample was drawn and before any test-window result was examined. Any later change is listed as a deviation in §8.1.*

**Input.** The `fp-sample.csv` that `ct evaluate` writes for the test window (days 3 to 7). The shipped engine and revision 1 each draw their own 200 names (§5); both are labelled with these rules, a name that is in both is labelled once, and both sets are reported.

**What the labeller may use.** The `name` and `brands` columns, and only these public, non-contact sources:
1. The brand's documented domains (the evidence bundle's `legitimate` list, and the brand's own public documentation, cited by URL).
2. The Majestic Million rank of the registrable domain, from one snapshot whose date is recorded.
3. CT history in the run's own stored names: when the registrable domain was first logged, how many names sit under it, and whether any certificate names it together with a domain on the brand's list (the shared-certificate rule of §5.1).

**What the labeller must not use.** The columns `verdict`, `risk_score_bp`, `codes` and `phishunt_listed`, any confirmation by a feed, and any DNS lookup or HTTP request to the host. This keeps the label independent of the engine's own reasoning and of the feeds that score it.

**Categories, applied in this order; the first that holds wins.**
1. **Brand-owned infrastructure.** The registrable domain is on the brand's list, or is documented as the brand's by the brand's own public documentation, or the shared-certificate rule links it to a domain on the list.
2. **Other legitimate.** The name is a generated or customer-assigned hostname under an operator's documented naming scheme (for example a cloud provider's own hostname pattern for a customer's resource), or the registrable domain has a Majestic rank of 100,000 or better and the brand token is explained by the name's structure (a customer's own label) and not by a lookalike of the brand's domain. A hosting platform alone is **not** enough: platforms such as `pages.dev` host phishing as well.
3. **Likely phishing.** Only on an explicit structural reason: the brand token sits on a registrable domain that is not the brand's and not in category 1 or 2, **and** either (a) it is joined to a lure word (login, secure, verify, account, support, wallet, recover, update, billing, or the like), or (b) the registrable domain is within edit distance 2 of a domain on the brand's list, or uses a homoglyph or a punycode form of it. "Likely" means a structural judgement, not a confirmation.
4. **Unknown.** Everything else, and every case in which two categories seem to apply. A doubt goes to unknown, never to likely phishing.

**Record.** Each label is written to the `label` column with the rule that decided it and, for categories 1 and 2, the URL or rank behind it, in an added `basis` column.

**Process.** A first pass labels the whole sample. A second pass, by a separate run that has this protocol and does not see the first labels, labels it again. The agreement between the two (raw agreement and Cohen's kappa) is reported, and every disagreement is listed with both bases. **Neither pass is a human domain expert**; a human spot-check of a random 20 labels is invited and, if made, reported with its result.

**Reporting.** Counts per category with 95 % Wilson intervals, per brand stratum and overall, and the sample's share extrapolated to all unconfirmed warn-level names by the strata's sizes. "Unknown" is reported as unknown and not split between the other categories. The labelled sample estimates the composition of the false alarms; it is not a measure of the engine's precision (§4, "Precision").

### 4.2 The final analysis, as it will be run

After the feed snapshots end on 2026-11-28 at 18:05 UTC, with the staged analysis binary (`cybermesh 0.3.6`, built from `07e6798`; the evaluation code, `apps/cybermesh-cli/src/ct_evaluate.rs`, and the analysis crate are unchanged on `main` since, checked on 2026-11-26; `Cargo.lock` has changed, and the staged binary keeps the lock it was built with):

1. `scripts/ct-eval.sh history` (adds OpenPhish's public history to the feeds).
2. `cybermesh ct evaluate --run <run> --evidence <shipped evidence> --from-ms 1795197923278 --to-ms 1795629922000 --out <dir>`, and again with `--rescore-evidence ct-evidence-rev1` (SHA-256 of its `brands.json` is `3a43b4f0…`, §5.1).
3. Window: days 3 to 7, from 2026-11-20 18:05:23 UTC to the end of the CT window, 2026-11-25 18:05:22 UTC, with the usual 24-hour burn-in.
4. Both reports and both false-alarm samples are published, whatever they show, including the failures.

## 5. Engine changes during evaluation

The run records engine 0.4.0 unchanged. Improvements, for example lists of brand owners' own infrastructure, may be derived **only from the first two days** (dev). Revised engines are scored **only on days 3–7** (test), by re-assessing the stored names offline, and are reported next to the shipped engine's results.

### 5.1 Revision 1 (frozen on 2026-11-20)

**What changed.** Revision 1 is engine 0.4.0 with six domains added to the brands' lists of their own domains (`legitimate`). Nothing else in the code or evidence changed.

| Brand | Added |
|---|---|
| amazon | `amazonaws.com.cn`, `amazonwebservices.com.cn`, `amazon.dev` |
| microsoft | `microsoft-int.com` |
| netflix | `netflix.net` |
| chase | `jpmchase.net` |

**How the domains were chosen.** Only certificates logged in the dev window were used, 2026-11-18 18:05 to 2026-11-20 18:05 UTC.
1. **Candidates.** These were the organisation-level domains behind the most warn-level flags. 70 % of all 330,621 such names fell under `amazonaws.com.cn` and `microsoft-int.com` alone.
2. **Rule.** A candidate is added to a brand's list only if at least one certificate in the dev window also names a domain already on that brand's list, or one added by this rule. A CA validates every name on a certificate, so one that names both domains was requested by someone who controls both.

**Evidence for each domain.**

| Added domain | Shares a certificate with |
|---|---|
| `microsoft-int.com` | `microsoft.com` (56) |
| `amazonaws.com.cn` | `amazon.com` (11) |
| `amazonwebservices.com.cn` | `amazonaws.com.cn` (22) |
| `amazon.dev` | `amazon.com` (27), `amazonaws.com` (10) |
| `netflix.net` | `netflix.com` (7) |
| `jpmchase.net` | `jpmchase.com` (123), `jpmorgan.com` (29), `chase.com` (3) |

*Correction (2026-11-20, after the freeze; the selection is unchanged).* The counts in parentheses are log entries, not distinct certificates. A certificate is logged as a precertificate and as a certificate, in several logs, and is often reissued with the same names. `cybermesh evidence suggest-owned-domains` ([ct-monitoring.md](ct-monitoring.md) §7) counts each set of names once, and groups names by the Public Suffix List as the engine does. With that counting, the certificates shared with the brand's existing domains are:
- `microsoft-int.com`: 1, logged 56 times over 30 hours;
- `amazonaws.com.cn`: 2;
- `amazonwebservices.com.cn`: 6, with `amazonaws.com.cn`;
- `amazon.dev`: 7;
- `netflix.net`: 2;
- `jpmchase.net`: 10. `jpmchase.com` is not on the brand's list.

The rule needs one shared certificate, so the same six domains qualify.

**Rejected.** These candidates did not meet the rule and stay flagged:
- `amazonaws.eu` and `amazonwebservices.eu`, which share certificates only with each other;
- `amazongamelift.com`, `microsoft-falcon.net` and `ppe-microsoft-falcon.net`, which share certificates with no other domain.

**Considered and not added: new brands.** All 24 visible confirmed hosts that were missed and had a known target were aimed at brands outside the 37 protected ones. But:
- the 18 Allegro hosts were covered only by wildcard certificates, so their names never appeared;
- the other 5 brands (HSBC, DPD, GLS, Bradesco, ING) had one host each.

Adding brands could have gained at most 5 hosts, chosen from the very examples being scored, at an unknown false-alarm cost from short tokens. They were therefore left out.

**Frozen evidence.** The brand list is [`evaluation-results/ct-eval-rev1-brands.json`](evaluation-results/ct-eval-rev1-brands.json): the shipped list (`datasets/demo/evidence/brands.json` as released in v0.3.2, SHA-256 `f174d379…5ec0c`) with the six domains added.
- File SHA-256: `3a43b4f0a460d91b7690304c27f02818193e556e0aaac22dcf54a177e843a217`.
- Pin in the evidence bundle: `sha256:0b2ede82bd042d06fc0f5759da7e3bead1940c7dfa150ce36270fc98864c46e7`.
- The other sources of the bundle are those of the shipped run.
- Later changes to the repository's brand list do not affect this evaluation. The run is scored with the bundle it started with and with this frozen one.

**Effect on the dev window**, re-scored offline with `ct evaluate --rescore-evidence`:

| Days 1–2 | Engine 0.4.0 (shipped) | Revision 1 |
|---|---|---|
| Names flagged at warn level | 330,621 | 87,841 (−73 %) |
| Names flagged at signal level | 376,484 | 132,233 (−65 %) |
| Names flagged at block level | 2,652 | 2,644 |
| Recall (warn) among visible confirmed hosts | 13 / 144 | 13 / 144 |
| Lead time (warn, median) | 24.1 h | 24.1 h |

No detection in the dev window was lost.

The test-window data (days 3–7) had not been examined when revision 1 was frozen. Scripts that read the name store, to find shared certificates and hosts visible under their own name, opened files that also hold later certificates. They used only certificates logged in the dev window.

## 6. Cost of decentralisation

The same range of tiles is processed in two ways:

- (a) by `cybermesh ct watch` as one process;
- (b) by a local CyberMesh network following the same log: a coordinator, *N* workers and one independent verifier, with `min_verifiers = 2`.

Measured for both:
- CPU seconds across all processes;
- bytes downloaded from the log;
- peer-to-peer traffic;
- time from the log timestamp to a verified record.

The question is what independent verification by several organisations costs in extra compute and bandwidth. That is the network's actual benefit, since raw capacity is not ([ct-monitoring.md](ct-monitoring.md)).

## 7. Limitations known in advance

- **Coverage of the sources.**
  - The feeds list only a fraction of all phishing, and they lean towards some brands.
  - The OpenPhish community feed is a subset of OpenPhish's commercial feed.
- **Scope of the CT data.**
  - Only three static CT logs are followed; RFC 6962 logs are not.
  - Let's Encrypt certificates are covered through Willow and Sycamore, but certificates from other CAs only in part.
- **Brands.** Only the 37 brands in the evidence are protected. Phishing against other brands counts against recall.
- **Length.** One week of data.
- **Wildcards and apex hosts.** The stored names do not distinguish a certificate for `*.example.com` alone from one that also names `example.com` itself. A phishing host at a domain's apex can therefore count as visible, and as flagged, from a wildcard-only certificate that does not cover it. This biases observability and recall upwards for apex hosts. Wildcard-only certificates are a minority, and the bias cannot be removed from this run's data. (Recorded on 2026-11-19, from an internal review, before any detection result was examined.)
- **Windows and burn-in.** The 24-hour burn-in applies to any window, including the test window of §5, whose certificates start at its own start.
- **Data terms.**
  - The OpenPhish community feed is for non-commercial use only.
  - Raw feed data and certificate names stay out of the repository (`eval-data/` is git-ignored).
  - Only aggregate results and a few illustrative names are published.

## 8. Results

### 8.1 Detection

*The test-window results (days 3–7) were produced on 2026-11-29 and are below. The raw reports, both false-alarm samples, the labels and the input digests are in `docs/evaluation-results/ct-test/`. `cybermesh ct evaluate` computes every figure in §4 from the run directory.*

#### Test window (days 3–7): the evaluation result

**What was run.** `cybermesh 0.3.6` (built from `07e6798`, the evaluation code unchanged on `main`), on the VM, over `--from-ms 1795197923278 --to-ms 1795629922000` (2026-11-20 18:05:23 to 2026-11-25 18:05:22 UTC) with the 24-hour burn-in, as in §4.2: once on the shipped evidence and once with `--rescore-evidence ct-evidence-rev1` (`brands.json` SHA-256 `3a43b4f0…`). The window holds 317,783,808 entries (1,241,343 tiles) from the three logs, with **no downtime**, 0 unreadable lines and 0 truncated name segments. Feeds: 240 phishunt and 22 OpenPhish snapshots. 3,809 hosts were confirmed by the primary sources (OpenPhish, Safe Browsing, PhishTank) and 3,726 by any source. The shipped run took 3 min 44 s and the re-scoring run 2 h 43 min.

**Detection (primary sources).** The two runs give the same recall figures: the revision removes false alarms and no catch.

| Measure | Result |
|---|---|
| Confirmed hosts visible in the logs before confirmation | 1,795 / 3,809 (47.1 %, 95 % CI 45.5–48.7 %) |
| …of which under their own name | 1,474 / 3,809 (38.7 %, 37.2–40.3 %) |
| Recall, signal level | 134 / 1,795 (7.5 %, 6.3–8.8 %) of visible; 3.5 % end to end |
| Recall, warn level | 80 / 1,795 (4.5 %, 3.6–5.5 %) of visible; **2.1 % end to end** (1.7–2.6 %) |
| Recall, block level | 14 / 1,795 (0.8 %, 0.5–1.3 %) of visible; 0.4 % end to end |
| Lead time over confirmation, median (IQR) | signal 21.3 h (10.8–48.0, n = 134); warn 22.9 h (13.4–47.9, n = 80); block 108.5 h (59.2–147.5, n = 14) |
| Detection latency (scan minus log time), shipped run | median 10 s, p90 16 s |
| Protected brands only (293 confirmed; 163 visible, 83 under their own name) | signal 87 / 163 (53.4 %) and 80 / 83 (96.4 %) under their own name; warn 45 / 163 (27.6 %) and 39 / 83 (47.0 %); block 12 / 163 (7.4 %) |

**Precision floor (warn level).** Shipped: 101 confirmed of 754,509 flagged names (0.013 %). Revision 1: 101 of 193,047 (0.052 %). Feeds confirm only a small part of real phishing, so this is a floor, not an estimate; the labelled sample below says what the other names are.

**Against phishunt.** 501 hosts were listed by phishunt in the window, 271 visible in our logs first. CyberMesh flagged 119 of them (43.9 %, 38.1–49.9 %) at signal level and 57 (21.0 %) at warn level. Where both flagged a host, CyberMesh's log timestamp was earlier for 118 of 120 (98.3 %), by a median of 10.7 h (IQR 2.7–38.3). **But phishunt caught more of the confirmed, visible hosts before confirmation than CyberMesh did.** At warn level: both 41, CyberMesh only 39, phishunt only 215, neither 1,500. At signal level: both 80, CyberMesh only 54, phishunt only 176, neither 1,485.

**Correction (2027-01-01): the caught-by counts favour phishunt and must not be read as a comparison of detectors.**
- **The cause.** Safe Browsing and PhishTank confirmations are read from phishunt's own feed (§2). A host confirmed that way is in phishunt's list by definition, and its `first_seen` is never later than the snapshot that confirms it. phishunt therefore counts as having caught every such host, whatever it did.
- **The size.** The run's raw data was deleted with its server, so the feeds were rebuilt from phishunt's public mirror (`0xDanielLopez/phishunt-feed`, two or three snapshots a day instead of hourly) and OpenPhish's public history. For the same window, phishunt "caught" all 226 hosts whose first confirmation came from its own feed.
- **An independent check.** OpenPhish does not depend on phishunt. Of the 3,132 hosts that OpenPhish first listed in the window, phishunt had 10 earlier. CyberMesh had flagged 40 earlier at warn level (`per_source_lead_hours` in the report). From 2 July to 17 November, phishunt had 195 of 49,155 earlier.
- **What phishunt is.** Its documentation lists Safe Browsing, urlscan.io, OpenPhish, PhishTank and TweetFeed as inputs next to CT logs. In the mirror up to 26 December, 8,348 of 8,444 hosts already carried the flag of another feed in the first snapshot that shows them. It is mostly a collection of other feeds, not a separate CT detector.
- **What does not change.** Every other figure in this section: recall, lead time, precision and the false-alarm labels do not use phishunt as a detector. The mirror can miss a host that was listed only between two snapshots, so the figures for phishunt are approximate.

**Compared with the dev window.** Warn-level recall among visible hosts was 13 / 144 (9.0 %) in the dev window and is 80 / 1,795 (4.5 %) here, about half. The lead time is similar (24.1 h against 22.9 h). The dev window held only one day of confirmations and tuned the engine, so the lower figure on held-out data is the one to quote.

**What this says.** Most confirmed phishing never appears under a name that carries a brand word, and about half of it has no matching entry in the three logs before it is confirmed, so a name-based monitor over these logs can flag only a small part of it: 2.1 % end to end at warn level. Where a protected brand's own name is in the certificate, signal-level recall is high (96.4 %), as the dev window found. The method is early (a median lead of about 23 hours) and fast (10 s), and it is not a sufficient detector on its own. No claim is made that CyberMesh finds most phishing. (An earlier version of this paragraph said that phishunt caught more of the same hosts; see the correction above.) The missed-hosts breakdown that the dev window has was not repeated for the test window; the breakdown of names below uses other hosts.

**Which names are missed (added on 2027-01-01).** The engine was run offline on the 49,037 host names that OpenPhish first listed from 2 July to 17 November 2026. This looks at names only: it does not say whether a certificate was visible.

| Host name | Share |
|---|---|
| Brand signal today | 5,542 (11.3 %), of which 3,341 (6.8 %) at warn level |
| Contains one of 54 words looked for from brands and services outside the protected list, for example Shopee, Xfinity or Allegro | 2,246 (4.6 %) |
| Contains the letters of a protected brand's token but gives no signal; includes chance matches such as storage hosts under `amazonaws.com` | 588 (1.2 %) |
| None of these words | 40,661 (82.9 %) |

The last row still holds some disguised spellings (`ldgr`, `meetamask`). A rule for them was tried: one changed, missing or added letter inside a label, and a few brand names without vowels. It was fixed on the hosts above and then scored once on 11,255 later hosts (first listed from 29 November to 26 December). Hosts with a brand signal went from 723 (6.4 %) to 801 (7.1 %). On 61,431 ordinary names from one log it added 38 flagged names to about 204. The rule is not in the engine. Rules on names alone leave most phishing unseen.

**What the false alarms are** (§4.1; neither pass is a human domain expert). The shipped sample is dominated by names under two brand-owned domains; revision 1 removes most of them and leaves a residue that these rules cannot classify.

| Label | Shipped, pass 1 / pass 2 | Revision 1, pass 1 / pass 2 |
|---|---|---|
| brand-owned infrastructure | 165 / 165 of 200 (82.5 %) | 36 / 36 (18.0 %) |
| other legitimate | 0 / 2 (0–1 %) | 2 / 20 (1–10 %) |
| likely phishing (structural) | 4 / 3 (1.5–2.0 %) | 18 / 17 (8.5–9.0 %) |
| unknown | 31 / 30 (15.0–15.5 %) | 144 / 127 (63.5–72.0 %) |

Intervals are in `label-summary.md`. Scaled to the 192,939 unconfirmed warn-level names of revision 1 (pooled share; stratum sizes are not in the report), about 16,400–17,400 (95 % CI 10,400–26,600) are likely phishing by structure alone and about 122,500–138,900 are unknown. "Likely phishing" is a structural judgement, not a confirmation, and "unknown" is not split between the other categories: **61 of the 144 unknown names in the revision-1 sample sit on four registrable domains** (`kennelstudio.com` 38, `amazonwebservices.eu` 14, `medellin.onl` 9, `amazongamelift.com` 2), which look like machine-generated names but have no documentation, listing or certificate link, so they stay unknown. The passes agree on 337 of 356 distinct names (94.7 %, Cohen's kappa 0.905; shipped 0.949, revision 1 0.811). Of the 19 disagreements, 18 are category-2 calls on operator naming schemes (14 names under `amazonwebservices.eu`, 2 under `amazongamelift.com`, 2 under `azure-api.net`): pass 2 used its general knowledge of them where pass 1 required documentation, and I found none for those domains. The last is `trustwallet-card.ltd`, whose lure word `wallet` pass 2 judged to be part of the brand token. Both labels are reported and not reconciled; every disagreement is in `label-summary.md`.

**Deviations from the pre-registered protocol and what to be careful about.**
1. **The history export ran from the staged checkout's `scripts/ct-eval.sh`.** The script on the VM is the version from the start of the run: it only clones the feed repositories, and it also cloned `0xDanielLopez/phishunt-feed`, which the analysis does not use. The exporting script is identical to `main`'s.
2. **One OpenPhish snapshot was set aside.** The commit of 2026-11-29 00:00 UTC is after the end of the feed snapshots (2026-11-28 18:05 UTC); `ct evaluate` ends its confirmation window at the last snapshot it finds, so the file was moved out of `feeds/` (not deleted) and the window ends with the phishunt snapshot of 2026-11-28 17:12 UTC.
3. **The labelling used the revision-1 list of brand domains for both samples** (the protocol says "the evidence bundle's list" without choosing one). This labels the six added domains as brand-owned in the shipped sample, which is the point of the revision.
4. **Pass 1 is a rules script with three hand judgements** (`judgements.json`), and **pass 2 is a model run** that saw the protocol and the same facts, not pass 1's labels. Neither is a human. A spot-check of 20 random labels by a human is still invited and has not been made.
5. **Before labelling I had seen the first rows of the shipped `fp-sample.csv` with its verdict and codes columns.** I used none of them; the labellers' input has the columns the protocol allows.
6. **Two vendor pages were read after the sample was known** (they could not be read before): AWS's EC2 endpoints page for `amazonaws.eu` and Microsoft's Defender for Cloud Apps page for `mcas-df.ms`. Their digests are in `inputs.sha256`.
7. **The shared-certificate rule was applied as written,** a certificate naming the domain together with a domain on the row's brand's list. It has a known weak side: a customer's certificate can name a public service and a brand's domain together; in the sample, `sslip.io` shares certificates with Microsoft's `azure.com`, but its row is for another brand (amazon), so the link was not applied and the row was labelled unknown.
8. **Extrapolation** uses the pooled share of a sample that is allocated proportionally per brand with a minimum of one; it is approximate.

**Limits.** One run of seven days on three logs; the confirmed set is what three feeds list; the false-alarm labels come from names, one Majestic snapshot (2026-11-30) and the run's own certificates; no host was contacted.

#### Dev window (days 1–2), engine 0.4.0 as shipped

These are tuning-window figures, published for transparency. They are not the evaluation result.
- **Window.** 2026-11-18 18:05 to 2026-11-20 18:05 UTC, about 135 million entries from the three logs, with no downtime.
- **Confirmations.** With the 24-hour burn-in, confirmations cover only the second day: 556 hosts confirmed by the primary sources.

| Measure | Result |
|---|---|
| Confirmed hosts visible in the logs before confirmation | 144 / 556 (25.9 %, 95 % CI 22.4–29.7 %) |
| …of which under their own name | 110 / 556 (19.8 %) |
| Recall (signal / warn / block) among visible hosts | 18, 13 and 6 of 144 (12.5 %, 9.0 %, 4.2 %) |
| Recall (signal / warn / block) among hosts visible under their own name | 18, 13 and 6 of 110 (16.4 %, 11.8 %, 5.5 %) |
| Recall (signal / warn) for the protected brands only | 13 / 13 and 11 / 13 of visible hosts |
| Lead time over confirmation (warn, median) | 24.1 h (IQR 12.4–29.2 h, n = 13) |
| Detection latency (scan minus log time, median) | 10 s |
| Precision floor (warn) | 23 confirmed of 330,621 flagged names |
| phishunt, same hosts | caught 18 of the 110 visible under their own name; listed 114 hosts in the window, 58 of them visible to us first, of which CyberMesh flagged 21, earlier than phishunt's `first_seen` for all 21 (median 10.2 h) |

**Why visible confirmed hosts were missed.** 126 of the 144 visible hosts were missed:
- **34 were covered only by wildcard certificates.** These include all 18 Allegro hosts and 12 on `workers.dev`.
- **87 of the remaining 92 have no known target and no protected brand's token.** Most are random-looking names on `pages.dev` and throwaway domains with no brand word at all.
- **The last 5 target brands outside the 37 protected ones.** These are HSBC, DPD, GLS, Bradesco and ING, one host each.
- **None** of the missed hosts contained a protected brand's token.

So recall is limited by the lexical approach (most phishing names carry no brand word) and by brand coverage, not by missed brand matches.

**Where the false alarms come from.** 70 % of warn-level names fall under two brand-owned domains, `amazonaws.com.cn` and `microsoft-int.com`. The rest are mostly hosting platforms (`pages.dev`, `wasmer.app`, `cpanel.site`, `workers.dev`), where many names look like real phishing that no feed has confirmed. Revision 1 (§5.1) addresses the first group.

### 8.2 Cost of decentralisation (measured 2026-11-19)

**Setup.**
- Data: the 128 most recent full tiles of Let's Encrypt Willow 2027h1 at the time, 32,768 certificates, scanned by `scripts/ct-cost.sh` on one Apple M3 Max laptop.
- Network: a coordinator (org-a), 5 workers in 4 organisations and one independent verifier (org-b).
  - Every tile goes to 2 workers of different organisations, 8 tiles per task.
  - Each verifier rescans 2 tiles per task.
  - Each worker's 1 % CPU budget is enforced.
- Both setups verify the log's checkpoint and prove every tile root they rely on.
- Downloads are what the HTTP client received, after decompression, on both sides.
- Workers are stopped cleanly before their final figures are read.

| | One process | CyberMesh network (7 processes) | Ratio |
|---|---|---|---|
| CPU | 1.3 s (39 µs per certificate) | 4.4 s (135 µs per certificate) | 3.5× |
| Downloaded from the log | 48.6 MB | 119.6 MB | 2.46× |
| Requests to the log | 134 | 493 | 3.7× |
| Peer-to-peer traffic | — | 0.82 MB (25 B per certificate) | — |
| Wall time | 4 s | 100 s | 25× |
| Tasks verified | — | 16 of 16, by both verifiers; 0 faults | — |

**By role.**
- The 5 workers used 3.3 s of CPU and downloaded 97.1 MB, which is 2.0×: every tile is scanned twice.
- The coordinator and the independent verifier each downloaded about 11 MB, 23 % of what one scanner downloads, and used about 0.5 s of CPU each. The coordinator rescanned 28 of the 128 tiles.

**How stable these numbers are.**
- The download ratio is stable: 2.45× in an earlier run of the same size.
- The CPU ratio is not. The earlier run, made while the laptop was compiling, gave 5.4× (7.5 s against 1.4 s). On a machine with fast and slow cores, a busy system moves processes to the slower ones, which raises CPU time for the same work. The table shows the run on a quiet machine.

**What it means.**
- **Download grows with volume.** It is replication (2×) plus the verifiers' spot checks (about 0.46×). Verifying costs about a fifth of scanning, which is the property the CT design depends on.
- **CPU.** The 3.5× includes fixed costs that a short run makes large: each process loads the engine and evidence (0.15 s each, about 1 s for the 7 processes) and exchanges heartbeats for the whole run. The part that grows with volume is the double scan plus the spot checks, about 2.5× by the components above. A long run should come closer to that, but this has not been measured.
- **Wall time** is slow by design: workers are capped at 1 % of a core. Throughput comes from the number of workers. At about 40 µs per certificate, the three logs of §1 (about 800 new entries a second) need about 0.03 of a core in one process, or about 0.07 of a core of worker CPU with replication 2, so at least 7 workers at 1 %.
- **Peer-to-peer traffic** is negligible next to the log download.

**What the extra cost buys.** It doesn't buy capacity: one small server does the job. It buys verification by a second, independent organisation of every task, and releases that no single operator can produce. The price is about 2.5× the download and 2.5–3.5× the CPU of one server.

**Worst case.** With 2 tiles per task, as in the local demo, every verifier rescans every tile (64 tiles: 3.5× the download, 4.5× the CPU). Task size is the knob that sets the cost of verification.

## Reproduce

```bash
cargo build --release -p cybermesh-cli
# eval-data/ct-evidence: the evaluation evidence (see evaluation.md) plus
# the three 2027h1 logs of datasets/ct-logs/public-static-ct-logs.json as its ct-logs source, then:
target/release/cybermesh evidence pin --dir eval-data/ct-evidence
scripts/ct-eval.sh start      # status | stop | history (after the run)
scripts/ct-eval.sh history    # OpenPhish snapshots from its git history
target/release/cybermesh ct evaluate --run eval-data/ct-run --evidence eval-data/ct-evidence --out eval-data/ct-run/eval
scripts/ct-cost.sh letsencrypt-willow-2027h1 128   # section 8.2

# False-alarm labelling (section 4.1; inputs and digests in docs/evaluation-results/ct-test/):
python3 -I scripts/ct-label-features.py --psl psl.dat --majestic majestic_million.csv --brands brands.json --out features.csv fp-sample-*.csv
# on the run host: zcat names/*/*.tsv.gz | grep -aF -f domains.txt | python3 -I scripts/ct-label-ct-history.py domains.txt brands.json > history.json
python3 -I scripts/ct-label-pass1.py features.csv history.json brands.json judgements.json pass1.csv
python3 -I scripts/ct-label-summary.py pass1.csv pass2.csv shipped=fp-sample-shipped.csv:754509:108 rev1=fp-sample-rev1.csv:193047:108
```
