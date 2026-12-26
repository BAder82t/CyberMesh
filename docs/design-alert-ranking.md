# Design: ranking and grouping brand-watch alerts

Status: implemented as `cybermesh brand-digest`. The test rules in section 4 were written before any
ranking was scored; section 5 has the results.

## 1. The problem

`brand-watch` reports every matching certificate as it is found. In the 2-hour run of
[design-verified-brand-alerts.md](design-verified-brand-alerts.md) (section 11) that was 93.5 alerts an
hour for PayPal and 1,438.8 for Facebook. Nobody can read that many.

In the first 8 minutes of log time of a new collection (Let's Encrypt Willow 2027h1, 2026-12-26), 297 of
342 Facebook alerts were on different registrable domains, but almost all followed one pattern:
`facebook--signup` followed by filler letters, under `.ph`. Grouping by domain does not reduce these.
For Amazon, 13 of 17 alerts came from two domains with machine-made subdomains.

## 2. What changes

1. **Groups.** Alerts that belong together become one item with a count and examples: the same
   registrable domain, or the same name pattern (brand, the words next to it, and the suffix, with
   filler and random parts removed).
2. **A priority for each group**, from its names only, with the reasons shown. It goes up when the brand
   stands as a word in the registrable name, and with lure words and abused suffixes. It goes down when
   the brand is only part of a longer word, or sits in a machine-made subdomain.
3. **A daily digest** of the top groups (10 by default) for each brand, with the number of groups and
   alerts not shown. The organisation's own certificates are a separate list, not ranked with lookalikes.

`alerts.jsonl` keeps every alert, unchanged. Ranking decides what is shown first and deletes nothing.
The engine, its scores and `ENGINE_VERSION` do not change.

## 3. What this does not do

It does not find more phishing. It orders what the names already show; a site whose name does not carry
the brand is still missed ([ct-evaluation.md](ct-evaluation.md) section 8.1).

## 4. How it is tested

* **Ordinary alerts:** `brand-watch` over about 3,000 tiles of one live log, ten brands. The first half
  (by log index) is for tuning, the second half for the test.
* **Confirmed phishing:** hosts from the history of the OpenPhish public feed that `brand-watch` flags for
  the brand. First seen before 2026-10-15: tuning. From 2026-10-15: test. Hosts on shared hosting
  platforms are left out, because the platform's wildcard certificate hides their names from the logs.
* **Measure:** each confirmed host is placed alone among a day's worth of ordinary groups, estimated by
  scaling the collected period to 24 hours. Reported per brand: the share that lands in the top 10, and
  in the top 50; and the number of groups a day against the number of alerts.
* **Baselines:** newest first, and the engine's existing risk score.
* The test half is scored once. Results are reported whether good or bad.

**One change after the rules were written:** `.ph` names are kept out of the groups. Random unregistered
names under `.ph` and `.net.ph` resolved to one address on 2026-12-26, so anyone can get a certificate for
a name nobody registered. The digest counts these names on a line of their own. None of the 46,885
OpenPhish hosts of the tuning period is a `.ph` name with one of these brands, but a few used `.ph` for
other brands.

**Known weaknesses of this test.** Ordinary alerts are not labelled, so some are phishing too, which makes
the measure pessimistic. Scaling an hour to a day overstates the number of groups, because groups repeat.
Confirmed hosts are not known to have had a certificate in this log. One log and one hour do not show how
the volume changes over a week.

## 5. Results (2026-12-26)

The test half held 1,569 lookalike alerts over 0.40 hours of log time. It was scored once, with the rules
frozen after tuning on the other half (0.49 hours).

| Share of confirmed hosts that reach | Newest first | Engine risk score | `brand-digest` |
|---|---|---|---|
| the top 10 of a day, test (169 hosts) | 0.4 % | 0.6 % | **8.3 %** (14) |
| the top 50 of a day, test | not measured | 0.6 % | **19.5 %** (33) |
| the top 10, tuning (381 hosts) | 0.6 % | 0.0 % | 7.6 % |
| the top 50, tuning | not measured | 2.6 % | 19.2 % |

| Brand (test half) | Alerts a day | Groups a day | Confirmed | In top 10 | In top 50 |
|---|---|---|---|---|---|
| paypal | 3,824 | 538 | 14 | 2 | 5 |
| coinbase | 717 | 538 | 22 | 0 | 0 |
| binance | 8,186 | 6,871 | 22 | 1 | 3 |
| amazon | 6,632 | 1,733 | 17 | 6 | 6 |
| apple | 3,944 | 2,988 | 71 | 4 | 18 |
| facebook | 70,327 | 2,510 | 22 | 0 | 0 |
| hsbc | 60 | 0 | 1 | 1 | 1 |
| royalmail | 120 | 120 | 0 | - | - |
| monzo, evri | 0 | 0 | 0 | - | - |

Alerts and groups a day are the half's counts scaled to 24 hours; a scaled count of 60 is one alert.

**What this says.**

* Ranking puts far more confirmed phishing in front of a reader than today's order does, and the test half
  agrees with the tuning half.
* **For a famous brand a daily top 10 still misses most of it.** More than ten suspicious names a day
  compete for ten places: the tuning half's top 10 for Apple includes `appleid-verify.top`,
  `apple-account-verify.top` and `icloudlogin.co`. Names alone cannot order these further.
* For HSBC, Royal Mail, Monzo and Evri the digest is short enough to read in full, but there is only one
  confirmed host among them. The benefit for a brand of that size is not shown by this test.
* The scale factor makes the measure coarse. One ordinary group ahead of a host counts as about 60 a day.
