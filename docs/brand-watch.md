# Brand watch: certificate alerts for one organisation

The brand-watch command follows public Certificate Transparency logs and reports certificates for an organisation's own domains and lookalikes of them. It runs as one process in one machine. It does not need any keys, evidence bundle, or CyberMesh network. The brand is built from the domains given through `--domain`.

```bash
cybermesh brand-watch --domain example.com
cybermesh brand-watch --domain example.com --domain example.co.uk --brand-token examplepay \
  --webhook https://hooks.example.net/ct --out /var/lib/brand-watch
```

A run of 90 seconds on 2026-12-09 for `paypal.com` started 40 tiles before the end of each of the three 2027h1 logs (the default logs then) and gave three alerts. The first name contains the brand in a longer name. The other two contain `paypay`, one letter away from `paypal`. PayPay is a real payments brand so these two are false alarms of the kind counted at the CT evaluation's signal level.

```
2026-12-09 23:39:20Z LOOKALIKE expresspaypalo.com www.expresspaypalo.com (issuer YE2, logged as certificate in letsencrypt-sycamore-2027h1)
2026-12-09 23:40:12Z LOOKALIKE tsrqponmlkjihgfedcbatangpyki.765kyqioadt.qwrzgfbu.upcnsrim.paypay.yeccoblockchain.com (issuer ZeroSSL ECC DV SSL CA 2, logged as precertificate in letsencrypt-willow-2027h1)
2026-12-09 23:41:01Z LOOKALIKE ponmlkjibgn576tz1z6azomr.765eaptibko.brdtjlfk.upcnsrim.paypay.yeccoblockchain.com (issuer ZeroSSL ECC DV SSL CA 2, logged as precertificate in letsencrypt-sycamore-2027h1)
```

## What it reports

| Alert | Certificate | Notes |
|---|---|---|
| `LOOKALIKE` | A name the engine flags for the brand: the brand token outside the watched domains (`acmecorp.example.net`), a near-miss spelling (`acmec0rp-login.com`) or a homograph | The same brand signals `cybermesh ct watch` records, the signal level of the [CT evaluation](ct-evaluation.md). Names are also checked with the hyphens in their labels removed, which the engine alone does not do: `acme-corp-login.net` for the token `acmecorp`, and `acme-corp.com` when `acmecorp.com` is watched |
| `OWN` | A name under a watched domain (`vpn.example.com`) | The organisation's own certificates appear here too. One it did not request may mean someone else obtained a certificate for its names. `--no-own` turns these off |

- **The brand.** Each `--domain` must be a registrable domain (`example.com`, not `www.example.com`); its subdomains are covered. The label before the public suffix, without hyphens, becomes a brand token (`my-shop.co.uk` gives `myshop`). `--brand-token` adds more, of at least 3 characters of `a-z` and `0-9`. An internationalised domain (`bücher.de`) gives no token, so one has to be given.
- **Once per certificate.** A certificate appears as a precertificate and a certificate, often in several logs. Both carry the same issuer and serial number (RFC 6962 §3.2), and each certificate is alerted once, also across restarts.
- **Each alert** carries the matching names, every name on the certificate (up to 50), the issuer, the serial number, the validity period, the log, the entry index and the time it was logged.
- **Start.** A new run starts at each log's current end. `--backfill-tiles N` starts N tiles (256 certificates each) earlier.

## Output

| File in `--out` (default `./brand-watch`) | Contents |
|---|---|
| `alerts.jsonl` | One line per alerted certificate. Each line is also printed |
| `seen.jsonl` | One key per alerted certificate (a hash of the issuer's DER name and the serial), with its expiry. Keys of certificates expired for more than 7 days are dropped when the file is next opened |
| `state/<log>.json` | The next tile to scan and the last accepted checkpoint. It moves past a tile only once the tile's alerts are on disk, so a crash can repeat an alert but never lose one |
| `events.jsonl` | Refused checkpoints, unproven tiles, fetch errors, certificates that do not parse, and webhook deliveries that failed or were dropped |

`--webhook URL` posts each alert as JSON (`application/json`), with a one-line summary in its `text` field. Only `https` URLs, or plain `http` to a loopback host, are accepted, without a user name or password. Delivery runs on its own thread from a queue of 1,000 alerts, so a slow endpoint does not hold up the scan. Only a 2xx answer counts as delivered. Delivery is best effort: three attempts, then an event. Alerts dropped because the queue is full, or still queued when the process stops, are recorded as events too. Event messages never contain the URL, whose path often holds the webhook's secret. `alerts.jsonl` is the record.

## Verification

All checkpoints need to be signed with the log's pinned key and need to be recent. All later checkpoints need to extend the last accepted one with a consistency proof. All tiles need to be proven against the signed checkpoint before being scanned. This is also the same check the `ct watch` command makes and the code is shared. A tile that fails is not scanned. It is recorded in the events file and tried again at the next poll.

## Cost

In the CT evaluation the three 2027h1 logs were growing at about 800 entries a second. Following these logs downloads about 645 bytes per entry using gzip. This adds up to about 45 GB a day. The scan needs about 0.03 of one CPU core ([ct-evaluation.md](ct-evaluation.md) §8.2, [ct-monitoring.md](ct-monitoring.md) §4).

On 2026-12-10 the six default logs were growing at about 695 entries a second (measured over 4 minutes). About 630 of these entries went to the 2027h1 logs and about 62 went to the 2027h2 logs. A certificate will go to the one shard of a log that covers its date of expiry. So, the 2027h2 shards will not double the cost. New entries will move from the 2027h1 shards to the 2027h2 shards during 2027. This would work better for a small server rather than a laptop on a home connection. The fewer logs are followed the less it will cost and cover. `--log` picks logs from the list.

## Limits

- **Coverage.** In the CT evaluation 47.1 % of confirmed phishing hosts can be found in the three 2027h1 logs before they were confirmed. A certificate that is only found in other logs is missed. Other logs can be added through a log list file (`--logs`, in the format of [`datasets/ct-logs/`](../datasets/ct-logs/), which also lists 17 classic RFC 6962 logs).
- **The default list expires.** The default logs are the 2027h1 and 2027h2 shards of Willow, Sycamore and ParcelYard. Each shard will only take certificates that expire in its half of the year. The last shards will take certificates that expire before 2027-12-15 for Willow, 2027-12-16 for Sycamore and 2028-01-01 for ParcelYard. A new 90-day certificate from around September 2027 will expire after these dates. It will go to a 2028 shard. It will be missed until a new log list is given.
- **Names only.** Matching works on names only. Lookalikes using other words would be missed as well as names hidden behind a wildcard certificate.
- **Common words.** Short tokens or ordinary words will give many alerts. This is because all names that have this word as a part will match. A warning is printed for tokens shorter than 5 characters.
- **One party.** No second organisation is checking these alerts. The CyberMesh network would add that check.
