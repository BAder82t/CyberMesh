# Brand watch: certificate alerts for one organisation

The brand-watch command follows public Certificate Transparency logs and reports certificates for an organisation's own domains and lookalikes of them. It runs as one process in one machine. It does not need any keys, evidence bundle, or CyberMesh network. Keys are needed only for the optional [signed list of own certificates](#signed-list-of-own-certificates). The brand is built from the domains given through `--domain`. A network mode reads the CyberMesh network's verified records instead of scanning every tile ([below](#network-mode)).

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
| `LOOKALIKE` | A name the engine flags for the brand: the brand token outside the watched domains (`acmecorp.example.net`), a near-miss spelling (`acmec0rp-login.com`) or a homograph | The same brand signals `cybermesh ct watch` records, the signal level of the [CT evaluation](ct-evaluation.md). Names are also checked with the hyphens in their labels removed, which the engine alone does not do: `acme-corp-login.net` for the token `acmecorp`, and `acme-corp.com` when `acmecorp.com` is watched. Brands joined to words such as `login` are checked too ([below](#short-and-misspelled-brands)) |
| `OWN` | A name under a watched domain (`vpn.example.com`) | The organisation's own certificates appear here too. One it did not request may mean someone else obtained a certificate for its names. `--no-own` turns these off |
| `UNAUTHORISED` | With `--own-certs`: a name under a watched domain, and a public key that the organisation has not signed for | See [below](#signed-list-of-own-certificates) |

- **The brand.** Each `--domain` must be a registrable domain (`example.com`, not `www.example.com`); its subdomains are covered. The label before the public suffix, without hyphens, becomes a brand token (`my-shop.co.uk` gives `myshop`). `--brand-token` adds more, of at least 3 characters of `a-z` and `0-9`. An internationalised domain (`bücher.de`) gives no token, so one has to be given.
- **Once per certificate.** A certificate appears as a precertificate and a certificate, often in several logs. Both carry the same issuer and serial number (RFC 6962 §3.2), and each certificate is alerted once, also across restarts.
- **Each alert** carries the matching names, every name on the certificate (up to 50), the issuer, the serial number, the validity period, the log, the entry index and the time it was logged.
- **Start.** A new run starts at each log's current end. `--backfill-tiles N` starts N tiles (256 certificates each) earlier.

### Short and misspelled brands

The engine finds a brand of 6 or more characters anywhere in a name, and its misspellings when they stand alone between dots and hyphens. A shorter brand it finds only as a whole word, because short brands are part of many ordinary words. `brand-watch` and `brand-digest` also look for brands joined to other words:

| Brand | Found | Not found |
|---|---|---|
| 3 to 5 characters (`asda`) | `asda-login.net`, `asdalogin.net`, `myasda.net`, `asda24.net`, `a5dalogin.net` | misspellings (`adsa-login.net`), and joined to a word not in the list (`asdaxq.net`) |
| 6 or more (`paypal`) | `mypaypalx.net`, `apypal-login.net`, `apypallogin.net` | a misspelling joined to a word not in the list (`apypalxq.net`) |

The list has about 130 words that phishing pages put next to a brand, mostly English. For a brand of 4 or 5 characters, a strong word such as `login` or `support` at one end is enough (`asdaxqlogin.net`). A brand of 3 characters that is also a word ending, such as `ing`, counts only at the start of a word. Misspellings of short brands are left out on purpose: one letter away from `apple` and `citi` are `ample` and `city`.

The rules were chosen on one half of the data below and then run once on the other half, with 32 brands that were used for the choice and 32 that were not. The names come from a public list of phishing names of November 2026 and from the million most linked domains.

| 2027-01-01, second half | Names | Flagged before | Added |
|---|---|---|---|
| Phishing names, 32 brands of 3 to 5 characters | 194,979 | 4,260 | 707 |
| Phishing names, 32 longer brands | 194,979 | 13,589 | 201 |
| Popular domains, short brands | 500,453 | 285 | 60 |
| Popular domains, longer brands | 500,453 | 579 | 16 |

Many of the 60 are the brands' own domains in other countries, which a brand's owner would watch as well. In a sample of 74,271 certificates from public logs, the short brands had 7 more alerts than the 28 before, and the longer ones 1 more than 3,964. That sample is too small to tell how many more alerts a day one brand gets. Network mode uses the engine alone and does not find these names.

## Signed list of own certificates

An `OWN` alert says that a certificate for the organisation's domain exists, not whether the organisation asked for it. With a signed list, `brand-watch` can tell. The organisation signs the public key and the names of each certificate it requests. Any other certificate for its domains that the scan reads in a followed log is reported as `UNAUTHORISED`. Once the scan has read a certificate with someone else's key, only a valid signature for that key keeps it from being reported, and that takes enough of the list's signing keys or a forged Ed25519 signature.

```bash
# Once, on the machine that requests the certificates. The root file goes to the watch machine.
cybermesh keygen --out own-certs.key
cybermesh key-info --key own-certs.key   # shows PUBLIC_KEY_HEX as "public_key"
cybermesh own-certs init --id example.com --public-key PUBLIC_KEY_HEX --out own-certs-root.json

# For each new certificate or renewal
cybermesh own-certs add --list own-certs.json --root own-certs-root.json \
  --key own-certs.key --cert /etc/letsencrypt/live/example.com/fullchain.pem

# On the watch machine, with the root and a copy of the list
cybermesh brand-watch --domain example.com \
  --own-certs own-certs.json --own-certs-root own-certs-root.json
```

- **What is compared.** The SHA-256 of the certificate's public key has to be in the list, and every name of the certificate under a watched domain has to be signed for that key. A wildcard covers only the same wildcard: a key signed for `*.example.com` is not signed for `pay.example.com`. Certificates that also carry a lookalike are checked too, and `--no-own` does not turn the check off.
- **Time to sign.** A certificate is logged before the organisation receives it, so by default an alert comes only if the list does not cover the certificate 15 minutes after it was seen. The list is read again when it changes, and no restart is needed. `own-certs add` can run as the deploy hook of an ACME client.
- **Sign first, and wait for nothing.** The organisation has the key before it requests the certificate. `own-certs add --csr request.pem` signs for the key and names of a certificate request. If every key is signed for in this way, and the list reaches the watch machine before the request goes out, `--own-certs-wait 0` reports any other certificate within about 10 seconds of it being read from the log. An authority that adds names to the request (some add `www.`) causes an alert, unless these names are in the request too.
- **Old lists.** Each change raises the list's sequence number. An older list, or other content with the same number, is refused, also after a restart. The list expires (`--valid-days`, 90 by default), and `own-certs add` without `--cert` renews it. An event announces the expiry up to 7 days before.
- **No valid list.** If the list is missing, expired or refused, nothing is signed for: every new certificate for the watched domains is reported, with that reason. A list accepted earlier in the same run stays in use until it expires. Lookalike alerts go on as usual.
- **Several signers.** `own-certs init --threshold 2` with several `--public-key` needs two signatures for each list. `own-certs add --out next.json` makes the proposal, and the second signer runs `own-certs co-sign --current own-certs.json`, which prints the new list and what it changes. A thief of one key can then not sign alone, as long as the second signer reads the changes.
- **Taking a key off.** `own-certs add --remove sha256:…` takes a public key off the list. Certificates logged later with that key are reported. Those logged before are not checked again. `own-certs show` prints a verified list. Beside each signing key, a file ending in `.own-certs-newest` holds the number of the newest complete list, so that an old list put in its place does not bring the key back. When several signers keep their keys apart, each file knows only the lists its own key signed or built on.

### Locking the DNS to one account

The list reports certificates. A CAA record in the DNS can prevent them: it names the certificate authorities that may issue for a domain. With the `accounturi` parameter ([RFC 8657](https://www.rfc-editor.org/rfc/rfc8657)) only one account at the authority may, so passing a domain check is not enough without that account's key. All publicly trusted authorities have to follow the parameter from 2027-03-15 ([ballot SC-098v2](https://cabforum.org/2026/05/13/ballot-sc098v2-process-rfc-8657-caa-parameters/)); before that, ask the authority.

```
example.com.  CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/12345"
example.com.  CAA 0 issuewild ";"
```

Whoever controls the DNS can change this record. So the organisation signs the values it expects, and `check-dns` compares them with the DNS:

```bash
cybermesh own-certs add --list own-certs.json --root own-certs-root.json --key own-certs.key \
  --caa 'letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/12345'
cybermesh own-certs check-dns --list own-certs.json --root own-certs-root.json
```

It checks the names in the list, their registrable domains, and any `--domain`, in the way an authority does: the records of the name itself or of the closest parent that has some. Parameter names have to be in lower case with no spaces around `=`, because an authority that does not recognise `AccountURI` ignores the limit. It exits with 1 if a record allows anything that is not signed for, if nothing limits who may issue, or if a name cannot be checked, so a timer can run it like `brand-status`. Answers are validated with DNSSEC from the root, whatever resolver gives them. `--require-dnssec` also fails if any step to the record, including the answer that a name has none of its own, is not signed with DNSSEC. Someone on the network could forge such an answer. Some resolvers, often those of home routers, leave out the data this needs; `--resolver IP` asks another one.

The lock does not hold for a subdomain that has CAA records of its own or is an alias (CNAME) for a name that has some. A forgotten alias to a service that someone else can take over is such a case. `check-dns` finds this only for names it is told about, and the signed list reports the certificate. Whoever runs the DNS of a name, or of a name it is an alias for, can also give the check one answer and an authority another; DNSSEC does not prevent that if they hold the zone's keys. The lock also rests on the authorities following the rules.

### What the signed list does not do

- It reports a certificate after it was issued. It does not stop the issuing or revoke anything.
- It sees only the followed logs, and only what is scanned while `--own-certs` is given. A certificate read in an earlier run without it is not checked later. One that waits for a signature when the process stops is reported by the next run with `--own-certs`.
- A certificate that cannot be read at all gives an `own_certificate_unparsed` event, not an alert, if it contains a watched domain. If only its names cannot be read, it is reported.
- A stolen private key of a certificate that is on the list gives no alert, because no new certificate is needed.
- Hosting providers and content networks often request certificates with keys of their own. Each of these has to be added as well, or it is reported.
- A forgotten signature gives a false alarm.
- It trusts the machine it runs on. Someone who can change the root file, the output directory or the program can silence it. A signing key on a web server is lost with that server.

## Output

| File in `--out` (default `./brand-watch`) | Contents |
|---|---|
| `alerts.jsonl` | One line per alerted certificate. Each line is also printed |
| `seen.jsonl` | One key per alerted certificate (a hash of the issuer's DER name and the serial), with its expiry. Keys of certificates expired for more than 7 days are dropped when the file is next opened |
| `state/<log>.json` | The next tile to scan and the last accepted checkpoint. It moves past a tile only once the tile's alerts are on disk, so a crash can repeat an alert but never lose one |
| `own-certs-state.json` | With `--own-certs`: the newest list accepted, and the certificates that wait for a signature. A certificate is written here before the scan moves past its tile |
| `status.json` | For each log, how far the scan is and when it last moved on, written every 10 seconds. `brand-status` reads it ([below](#running-it-all-the-time)) |
| `events.jsonl` | Refused checkpoints, unproven tiles, fetch errors, certificates that do not parse, webhook deliveries that failed or were dropped, and signed lists of own certificates that were accepted, refused or are about to expire |

`--webhook URL` posts each alert as JSON (`application/json`), with a one-line summary in its `text` field. Only `https` URLs, or plain `http` to a loopback host, are accepted, without a user name or password. Delivery runs on its own thread from a queue of 1,000 alerts, so a slow endpoint does not hold up the scan. Only a 2xx answer counts as delivered. Delivery is best effort: three attempts, then an event. Alerts dropped because the queue is full, or still queued when the process stops, are recorded as events too. Event messages never contain the URL, whose path often holds the webhook's secret. `alerts.jsonl` is the record.

## Contact address for the logs

`--log-contact security@example.com` puts an e-mail address in the `User-Agent` header of every request to a CT log, so that the log's operator can reach whoever runs the command. Without it no address is sent. Some logs limit clients that give none: Geomys Tuscolo answers them with status 429 at times. `events.jsonl` then has an event with that status, and the scan tries again at the next poll.

The address goes only to the logs that are followed. It is not sent to the webhook and not written to the output directory. A shared mailbox is better than a personal address.

## Running it all the time

`brand-status` says whether the scan still moves, and exits with 1 if it does not:

```bash
cybermesh brand-status --out /var/lib/cybermesh-brand-watch
```

A log is not current if for more than 30 minutes its scan has neither moved on nor found that nothing is left to scan (`--max-age-mins`), or if more than 3,000 tiles are left (`--max-behind`). This covers a process that died, a log that cannot be reached, a refused checkpoint and a tile that cannot be fetched or proven. A log that never answers in a new run is reported after the same 30 minutes. A restart does not reset the time, so a process that crashes again and again is reported too. `--json` prints the same for scripts. Network mode does not write `status.json`.

**On Linux**, three systemd units are in `deploy/systemd/`. The scan runs unprivileged with write access only to its state directory, and a timer runs `brand-status` every 10 minutes.

```bash
sudo useradd --system --home /var/lib/cybermesh --shell /usr/sbin/nologin cybermesh
sudo install -d -m 755 /etc/cybermesh
echo 'BRAND_WATCH_ARGS=--domain example.com' | sudo install -m 600 /dev/stdin /etc/cybermesh/brand-watch.env
sudo cp deploy/systemd/cybermesh-brand-* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cybermesh-brand-watch.service cybermesh-brand-status.timer
```

When a log is not current, `cybermesh-brand-status.service` fails. `systemctl --failed` lists it and `journalctl -u cybermesh-brand-status` gives the reason. To be told, add an `OnFailure=` unit that sends a message, with `sudo systemctl edit cybermesh-brand-status.service`. This check runs on the same machine, so it cannot report that the machine is down.

**On macOS**, use [`deploy/launchd/org.cybermesh.brand-watch.plist`](../deploy/launchd/org.cybermesh.brand-watch.plist) with your own domains in it, in the same way as for the worker ([operator-guide.md](operator-guide.md) §2, step 6), with `/usr/local/var/lib/cybermesh-brand-watch` as the state directory. It has no timer for `brand-status`.

**In a container**, with the image built from `deploy/docker/Dockerfile`:

```bash
docker build -f deploy/docker/Dockerfile -t cybermesh .
docker run -d --name brand-watch --restart unless-stopped -v brand-watch:/demo \
  --health-cmd 'cybermesh brand-status' --health-interval 10m --health-retries 1 \
  cybermesh brand-watch --domain example.com
```

`docker ps` then shows the container as `unhealthy` when a log is not current.

`alerts.jsonl` and `events.jsonl` are not rotated. During an outage each log adds a line to `events.jsonl` at every poll (30 seconds by default).

## Daily digest

`brand-digest` groups and ranks what `brand-watch` found, with the same `--domain` and `--brand-token`:

```bash
cybermesh brand-digest --alerts brand-watch/alerts.jsonl --domain example.com
```

It lists the 10 groups most likely to be phishing in the last 24 hours (`--top`, `--hours`), each with the reasons for its place. Certificates for the same domain are one group. So are domain names that differ only in digits or random parts, and names with the same brand, lure words and suffix (`example-login-red.top` and `example-login-blue.top`). The digest always says how many groups are not shown, and how many of them have a priority equal to or higher than the last one shown. Certificates reported as `UNAUTHORISED` come before all groups. The organisation's own certificates are counted apart, as are names under `.ph`, where unregistered names resolve too. `--json` gives every name of each listed group. It only reads the alerts file, which keeps every alert.

With an earlier way of grouping, in a test on a live log, 8.3 % of confirmed phishing hosts reached the top 10 of a day, against 0.6 % when ordered by risk score. For a famous brand the top 10 misses most of it. The present grouping has not been scored on new data yet ([design-alert-ranking.md](design-alert-ranking.md) sections 5 and 6).

## Verification

All checkpoints need to be signed with the log's pinned key and need to be recent. All later checkpoints need to extend the last accepted one with a consistency proof. All tiles, and the entries of an unfinished last tile, need to be proven against the signed checkpoint before being scanned. This is also the same check the `ct watch` command makes and the code is shared. A tile that fails is not scanned. It is recorded in the events file and tried again at the next poll.

## Cost

In the CT evaluation the three 2027h1 logs were growing at about 800 entries a second. Following these logs downloads about 645 bytes per entry using gzip. This adds up to about 45 GB a day. The scan needs about 0.03 of one CPU core ([ct-evaluation.md](ct-evaluation.md) §8.2, [ct-monitoring.md](ct-monitoring.md) §4).

The default logs have changed since then. They are now all current logs of two operators: Let's Encrypt (Willow and Sycamore) and Geomys (Tuscolo and Trastevere). They download about 45 to 50 GB a day (estimated from samples on 2027-01-01). A certificate goes to the one shard of a log that covers its date of expiry, so more shards do not multiply the cost. A shard is no longer followed once it takes only expired certificates. This works better for a small server than for a laptop on a home connection. The fewer logs are followed, the less it costs and covers. `--log` picks logs from the built-in lists, also those that are not defaults.

Google ParcelYard was a default until 2027-01-01. It is still in the built-in list and can be named with `--log google-parcelyard-2027h1`, next to the other logs to follow.

### Full coverage

`--full-coverage` follows every current log of all log operators but the largest, Sectigo:

```bash
cybermesh brand-watch --domain example.com --full-coverage
```

Chrome, Firefox and Safari accept a publicly trusted certificate only with signed receipts from logs of at least two different operators ([Chrome](https://googlechrome.github.io/CertificateTransparency/ct_policy.html), [Firefox](https://wiki.mozilla.org/SecurityEngineering/Certificate_Transparency), [Safari](https://support.apple.com/en-us/103214)). Two different operators cannot both be the one left out. So each new certificate that these browsers accept has a receipt from a log that is followed, whoever requested it and whichever logs were chosen. Following fewer operators does not give this: a certificate can then have both receipts from operators that are not followed.

It holds under these conditions:

- **The certificate was logged after the run started.** A new run starts at the current end of each log. Certificates logged before are not checked, except the last ones that `--backfill-tiles` asks for.
- **The log publishes what it signed for.** A log that signs a receipt and hides the certificate breaks it. Browsers remove such logs, but only after someone notices. Two operators would be needed for a certificate that is also in a second followed log.
- **The list of logs is up to date.** The built-in table ([`log-operators.json`](../datasets/ct-logs/log-operators.json)) has the logs that Chrome's list of 2026-12-31 and Apple's list of 2027-01-01 accept. Two Cloudflare logs (Raio) are accepted only by Safari and are included. Browsers add logs and operators several times a year, and the table changes only with a new version of CyberMesh. After 70 days, when Chrome also stops relying on its own copy, a warning is printed and coverage is no longer claimed.
- **The scan is current.** `brand-status` tells when a log is not, and then does not claim full coverage. Classic logs may take up to 24 hours to publish a certificate. Logs are read in blocks of 256 certificates. In a slow log that takes long to fill a block, the certificates of an unfinished one are checked after about 10 minutes.
- **The client checks receipts.** Programs that do not ask for them, and devices with an own certificate authority installed, accept certificates that are in no log.

At the start, and in `status.json` and `brand-status`, `brand-watch` says for which operators every current log is followed and whether this condition is met. It also does so for logs chosen with `--log` or `--logs`, by their keys and not by their names.

It downloads about 430 GB a day, or 40 Mbit/s all the time (estimated from samples on 2027-01-01; all operators together about 570 GB). In the first 10 minutes of a run on a small server it used 18 % of one core and at most 156 MB of memory. The systemd unit allows one full core, so that it can catch up after an outage. It also finds more lookalikes, so there are more alerts to read. The logs of DigiCert and Cloudflare and some of TrustAsia have the older interface (RFC 6962), which gives at most 256 certificates per request. `brand-watch` reads up to 8 such blocks at the same time from these logs, and still checks and records them in order.

### How the default logs were chosen

Trastevere was added on 2027-01-01, so that every log of Geomys is followed. It has no row in this table, which was measured before.

Entries of the last three hours were sampled from the active public logs on 2026-12-31. For each issuer, the certificates it issued were compared with those that reached a set of logs, either with a receipt from one of them or copied there within a day. The shares were weighted by the issuers of 6,255 phishing hosts (phishunt's public feed, March to December 2026).

| Logs | Certificates of phishing hosts' issuers seen | Download a day |
|---|---|---|
| Willow, Sycamore, ParcelYard (the earlier default) | 85 to 91 % | about 59 GB |
| **Willow, Sycamore, Tuscolo (the present defaults without Trastevere)** | **95 to 96 %** | **about 36 GB** |
| These and ParcelYard | 95 to 96 % | about 70 GB |
| These and DigiCert Sphinx | about 98 % | about 82 GB |

- **What the change gains.** Certificates of Google Trust Services (22 % of the phishing hosts): from 50 to 64 % seen, to about 88 %. Let's Encrypt (70 %) copies practically all its certificates to Willow and Sycamore.
- **What it may lose.** Some certificates of DigiCert, SSL.com and GoDaddy (3 % of the phishing hosts together) were found in ParcelYard and may not be in the new defaults. An organisation that expects lookalikes from these issuers can use [full coverage](#full-coverage), or name DigiCert Sphinx with `--log` next to the other logs.
- **How sure this is.** It is one sample of three hours, at the end of a year. A range is given where the overlap of the logs is not known. The 2 % of hosts with other issuers are left out. The share is of certificates, not of phishing found: a lookalike also has to carry the brand in its name.

## Network mode

With `--records`, brand-watch will read the signed verification records of the CyberMesh network. It will not need to scan each tile. This is step 2 in the design for verified brand alerts ([design-verified-brand-alerts.md](design-verified-brand-alerts.md)). This will run on the node of the organisation's own verifier. This node already gets the records of other verifiers as well.

```bash
cybermesh brand-watch --domain paypal.com \
  --records state/verifier/records --records state/verifier/received-records \
  --manifest manifest.json --root governance-root.json --evidence evidence
```

The brand comes from the pinned brand table. It is the entry where all the domains given with `--domain` are legitimate. If no entry has them then the command will not start. This means that only a brand the network scans for can be watched. This mode will refuse `--brand-token`, `--logs`, `--log`, `--full-coverage`, and `--backfill-tiles` and will not give any `OWN` alerts.

A certificate will be alerted if two things are true.

1. At least `--min-confirming` verifier operators have signed a `verified` record for the certificate's tile. The default is 2. The tile needs to be in the record's `tiles_rescanned`. The record's matches need to show the certificate's entry with a name that the pinned engine attributes to the brand. The node's own verifier counts. So with the default, at least one other organisation has to re-scan the tile. Each operator is counted once. Records are checked as `ct report` would check them. This makes sure that an enrolled verifier has signed the record. It also makes sure that the verifier in the record is the signer and is part of the named operator.
2. The node downloads that one tile and checks it using a checkpoint signed with the log's pinned key. Then the engine will need to flag a name on the certificate at that entry for the brand.

Only point 2 will decide what the alert will say. A worker or verifier will not be able to make the node alert for a certificate that is not in the log or that the engine does not flag. Each alert will have a `confirmed_by` field. This field will have the operators, their verifier keys, task ids, and record digests. The text of each alert will end with the operators.

| Event | Meaning |
|---|---|
| `not_confirmed` | A match for the brand in a verified record that fewer than `--min-confirming` operators had confirmed `--confirm-wait-secs` (default 3600) after its first record was signed, including a match that no verifier re-scanned. It stays pending and is alerted if more operators confirm it later |
| `match_not_in_log` | Records confirmed a match, but the certificate at that entry of the proven tile has no name flagged for the brand |
| `truncated_tile` | A verified record capped the matches of a tile, so a match for the brand may be missing from it. The node scans this tile itself, and alerts from it have an empty `confirmed_by` |
| `gap` | Tiles between verified ranges of a log that no verified record covers, still open after `--confirm-wait-secs` |
| `lag` | At most hourly for each log: the tiles between the newest verified tile and the log's latest signed checkpoint |
| `not_covered` | A pinned log with no verified record at all: none of its certificates can be alerted |
| `record_refused` | A file in a records directory that is not a valid verification record for this network, or a record for more than 16 tiles |
| `evidence_differs` | Records signed for another engine or other evidence pins than this node's. They do not count |
| `log_not_pinned` | Records name a log that the evidence does not pin |
| `checkpoint_refused`, `tile_not_yet_in_checkpoint` and other refusals | As in standalone mode, but each is written once for a log or tile and tried again later |

A record will only count if it is not more than 30 days old and not dated in the future. Verifier nodes will keep received records for 30 days. Therefore, older records of the node's own verifier will not be used to get old matches back. The record also needs to be for the engine and the evidence that this node pins, as a verifier checks for each task. Also, this record has to be for at most 16 tiles. A refused tile or checkpoint will be written as an event once and will be tried again after one minute. Then it waits twice as long each time, up to an hour. `--max-tiles-per-poll` will limit how many tiles one poll will download.

`state/network.json` keeps the accepted checkpoints and the matches, capped tiles, and gaps that are settled. The records are read again after a restart. An alert is written before its match is marked as settled and each certificate is alerted once. A restart will neither lose nor repeat an alert, except that a crash while an alert is being written can repeat it, as in standalone mode. The manifest and evidence are read when the command starts. A new one would need a restart.

`stats.jsonl` in network mode will get one line per poll: the bytes and requests sent to CT logs so far. It will also get the tiles downloaded, the alerts sent, the matches waiting for confirmation and the records read. `scripts/brand-alerts-measure.sh` uses it to know what a subscriber is downloading.

Network mode needs verifiers that list the brand in `confirm_brands` ([ct-monitoring.md](ct-monitoring.md) §5). At least `--min-confirming` verifier organisations need to be asked to list it. It misses what workers do not report: certificates for the organisation's own names and lookalikes separated by hyphens. Collusion between two worker operators that hide the same match can only be caught through a uniform spot check by a verifier. Sections 5 and 7 of the design give the numbers. On 256 tiles of a live log, network mode gave every alert that standalone gave for six brands except one hyphen-split name (section 10 of the design). Over 2 hours of a live log an alert came in with a median of about 86 s after the certificate's timestamp. The subscriber downloaded about the same amount as a standalone scan of the log (section 11 of the design). Most of it was for its own verifier.

## Limits

- **Coverage.** In the CT evaluation 47.1 % of confirmed phishing hosts can be found in the three 2027h1 logs followed then (Willow, Sycamore, ParcelYard) before they were confirmed. This has not been measured again for the present default logs. A certificate that is only found in other logs is missed. [Full coverage](#full-coverage) closes this for certificates that browsers accept, at about ten times the download. Other logs can be added with `--log`, or through a log list file (`--logs`, in the format of [`datasets/ct-logs/`](../datasets/ct-logs/)).
- **The built-in lists expire.** Each shard only takes certificates that expire in its half of the year. The last default shards take certificates that expire before 2028-12-20 (Sycamore), 2028-12-21 (Willow) and 2029-01-01 (Tuscolo and Trastevere). A new 90-day certificate from around September 2028 will expire after these dates and be missed, until a newer version or log list is used. The logs of Google and Cloudflare in the lists end earlier, with certificates that expire before 2028-01-01, as no later ones were accepted yet. New logs of other operators are missed from the day browsers accept them.
- **Geomys limits clients that give no contact address.** Tuscolo refuses some of their requests with status 429 and asks for an address. In a run of two hours on 2026-12-31, `brand-watch` without an address followed the 2027h1 and 2027h2 shards and was never refused. A longer run, several instances behind one address, or catching up after an outage has not been tested. A refusal is written to `events.jsonl` and the tiles are tried again at the next poll. `--log-contact` gives an address ([above](#contact-address-for-the-logs)).
- **Names only.** Matching works on names only. Lookalikes using other words would be missed as well as names hidden behind a wildcard certificate.
- **Short brands.** Misspellings of brands shorter than 6 characters are not found, except digits for letters ([above](#short-and-misspelled-brands)).
- **Common words.** Short tokens or ordinary words will give many alerts. This is because all names that have this word as a part will match. A warning is printed for tokens shorter than 5 characters.
- **One party.** No second organisation is checking these alerts. Network mode adds that check.
