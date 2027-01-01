//! `cybermesh brand-watch`: certificate alerts for one organisation's own domains.
//!
//! It follows public CT logs and reports these kinds of certificate:
//! - **own**: a certificate naming one of the watched domains or a subdomain of one. Expected
//!   for certificates the organisation requested itself; unexpected ones may mean someone else
//!   obtained a certificate for its names.
//! - **lookalike**: a certificate with a name the engine flags as impersonating the brand
//!   (the brand token outside the watched domains, a near-miss spelling, or a homograph): the
//!   same brand signals `ct watch` records, the "signal" level of the CT evaluation. Names are
//!   also checked with the hyphens inside their labels removed, which the engine alone does
//!   not do: `acme-corp-login.com` for the token `acmecorp`, or `acme-corp.com` when
//!   `acmecorp.com` is watched.
//! - **unauthorised** (with `--own-certs`): a certificate for a watched domain that the
//!   organisation's signed list does not sign for (see `own_certs`).
//!
//! Every checkpoint and tile is verified exactly as in `ct watch` (pinned log key, freshness,
//! consistency with the last accepted checkpoint, tile roots proven against it). Nothing needs
//! keys, an evidence bundle or a CyberMesh network; the brand is built from `--domain`.
//!
//! Output directory (`--out`):
//! - `alerts.jsonl`: one line per alerted certificate.
//! - `seen.jsonl`: one key per alerted certificate (a hash of the issuer's DER name and the
//!   serial), so a certificate is reported once, although it appears as a precertificate and a
//!   certificate, in several logs and again after a restart. Keys of expired certificates are
//!   dropped when the file is next opened.
//! - `state/<log>.json`: the next tile to scan and the last accepted checkpoint. It moves past
//!   a tile only once the tile's alerts are on disk, so a crash can repeat an alert but never
//!   lose one.
//! - `own-certs-state.json`: with `--own-certs`, the newest list accepted and the certificates
//!   that wait for a signature.
//! - `events.jsonl`: refused checkpoints, unproven tiles, certificates that do not parse,
//!   and webhook failures.
//!
//! Webhook delivery runs on its own thread from a bounded queue, so a slow or dead endpoint
//! never holds up the scan. It is best effort: alerts still queued when the process stops, or
//! dropped because the queue is full, are recorded as events, and `alerts.jsonl` is the record.
//!
//! With `--records`, brand-watch runs in network mode instead (see `brand_watch_network`): it
//! reads the network's signed verification records and downloads only the tiles they confirm.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use clap::Args;
use cybermesh_analysis::features::host_parts;
use cybermesh_analysis::{
    Brand, CtLogApi, CtLogInfo, Engine, EvidenceBundle, normalize_domain, scoring,
};
use cybermesh_ct::names::certificate_summary;
use cybermesh_ct::rfc6962::PARALLEL_TILES;
use cybermesh_ct::{CtError, EntryKind, LogAuthenticator, TileSource, is_brand_signal};
use cybermesh_protocol::FindingCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::brand_joined::{Joined, joined};
use crate::ct_watch::StopOnPanic;
use crate::ct_watch::{
    EventRecord, Head, Jsonl, Refusal, check_extends, fetch_checkpoint, now_ms, proven_entries,
    stop_on_signal,
};
use crate::log_coverage::{self, Coverage};
use crate::own_certs::{Guard, OwnKey, mentioned, unauthorised_key};
use crate::util::{read_json, write, write_json};

/// A log whose last tile has not filled for this long is read up to its end, so that in a slow
/// log a certificate does not wait for 255 others. Fast logs fill a tile within minutes, and
/// reading their last tile again and again would only repeat downloads.
const TAIL_AFTER: Duration = Duration::from_secs(600);

/// How long a follower waits after a tile was refused, if it had taken others before it.
const AFTER_REFUSAL: Duration = Duration::from_secs(5);

/// How often `status.json` is written.
const STATUS_EVERY: Duration = Duration::from_secs(10);

/// Registrable domains under which every subdomain is a separately controlled site.
const HOSTING_PLATFORMS: &str =
    include_str!("../../../datasets/demo/evidence/hosting-platforms.txt");

/// At most this many names of one certificate are copied into an alert.
const MAX_ALERT_NAMES: usize = 50;

/// Alerts waiting for the webhook. When it is full, further alerts are not posted.
const WEBHOOK_QUEUE: usize = 1000;

/// Brand tokens shorter than this tend to match ordinary words; a warning says so.
const SHORT_TOKEN: usize = 5;

/// A seen key is kept this long after its certificate expires (seconds).
const SEEN_GRACE_SECS: i64 = 7 * 86_400;

#[derive(Args, Debug, Clone)]
pub struct BrandWatchArgs {
    /// A registrable domain the organisation owns, e.g. `example.com`. Repeat for several.
    /// The label before its public suffix (without hyphens) becomes a brand token.
    #[arg(long = "domain", required = true)]
    pub domains: Vec<String>,
    /// An extra brand token: at least 3 characters of `a-z` and `0-9`. Repeat for several.
    #[arg(long = "brand-token")]
    pub tokens: Vec<String>,
    /// CT log list, in the format of `datasets/ct-logs/*.json`. Default: the current logs of
    /// Let's Encrypt (Willow, Sycamore) and Geomys (Tuscolo, Trastevere).
    #[arg(long)]
    pub logs: Option<PathBuf>,
    /// Follow only this log id, from the `--logs` file or else from the logs the program knows
    /// (`datasets/ct-logs/`). Repeat for several.
    #[arg(long = "log")]
    pub log_ids: Vec<String>,
    /// Follow every current log of all log operators but the largest (Sectigo). Browsers accept
    /// a certificate only with receipts from two operators, so each one they accept is then in
    /// a followed log. Downloads about 430 GB a day.
    #[arg(long, conflicts_with_all = ["logs", "log_ids"])]
    pub full_coverage: bool,
    /// Output and state directory (created; an existing one is resumed).
    #[arg(long, default_value = "brand-watch")]
    pub out: PathBuf,
    /// On a new run, start this many full tiles (256 certificates each) before each log's
    /// current end, instead of at the end.
    #[arg(long, default_value_t = 0)]
    pub backfill_tiles: u64,
    /// Do not report certificates for the watched domains themselves.
    #[arg(long)]
    pub no_own: bool,
    /// The signed list of your own certificates (`cybermesh own-certs`). A certificate for a
    /// watched domain that it does not sign for within `--own-certs-wait` is reported as
    /// UNAUTHORISED, also with `--no-own`. The file is read again when it changes.
    #[arg(long, requires = "own_certs_root")]
    pub own_certs: Option<PathBuf>,
    /// How long the list may take to sign for a certificate that was logged. Use 0 if every key
    /// is signed for before its certificate is requested (`own-certs add --csr`).
    #[arg(
        long,
        value_name = "MINUTES",
        default_value_t = 15,
        requires = "own_certs"
    )]
    pub own_certs_wait: u64,
    /// The root file with the keys that sign the list (`cybermesh own-certs init`).
    #[arg(long, requires = "own_certs")]
    pub own_certs_root: Option<PathBuf>,
    /// POST each alert as JSON to this URL (https, or plain http to a loopback host).
    #[arg(long)]
    pub webhook: Option<String>,
    /// An e-mail address that is sent to the CT logs with every request, so that a log's
    /// operator can reach you. Some logs limit clients that give none. Default: none is sent.
    #[arg(long, value_name = "EMAIL")]
    pub log_contact: Option<cybermesh_ct::http::Contact>,
    #[arg(long, default_value_t = 30)]
    pub poll_secs: u64,
    /// Data tiles downloaded per poll at most (in network mode too).
    #[arg(long, default_value_t = 64)]
    pub max_tiles_per_poll: u64,
    /// Stop after this many seconds. Default: run until stopped.
    #[arg(long)]
    pub duration_secs: Option<u64>,
    /// Network mode: read the signed verification records in this directory instead of
    /// scanning the logs, e.g. a verifier node's `state/verifier/records` and
    /// `state/verifier/received-records`. Repeat for several. The brand then comes from the
    /// pinned brand table, and only lookalike certificates are reported.
    #[arg(
        long = "records",
        requires_all = ["manifest", "root", "evidence"],
        conflicts_with_all = ["tokens", "logs", "log_ids", "full_coverage", "backfill_tiles", "own_certs"]
    )]
    pub records: Vec<PathBuf>,
    /// Network mode: the signed trust manifest that enrols the verifiers.
    #[arg(long, requires = "records")]
    pub manifest: Option<PathBuf>,
    /// Network mode: the governance root that signs the manifest.
    #[arg(long, requires = "records")]
    pub root: Option<PathBuf>,
    /// Network mode: the pinned evidence bundle (brand table, engine evidence and CT logs).
    #[arg(long, requires = "records")]
    pub evidence: Option<PathBuf>,
    /// Network mode: distinct verifier operators that must have re-scanned a certificate's
    /// tile before it is alerted. The node's own verifier counts.
    #[arg(
        long,
        requires = "records",
        default_value_t = crate::brand_watch_network::DEFAULT_MIN_CONFIRMING
    )]
    pub min_confirming: usize,
    /// Network mode: a match with fewer confirmations this long after the first one is
    /// written to `events.jsonl` (`not_confirmed`); a gap in the verified tiles this old is too.
    #[arg(
        long,
        requires = "records",
        default_value_t = crate::brand_watch_network::DEFAULT_CONFIRM_WAIT_SECS
    )]
    pub confirm_wait_secs: u64,
}

/// The watched organisation: its brand (tokens and legitimate domains) and owned domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    pub brand: Brand,
    pub owned: BTreeSet<String>,
}

/// A brand token from a registrable label: hyphens removed, then 3+ chars of `[a-z0-9]`.
/// Internationalised (`xn--`) labels give none: the engine compares those by their decoded
/// form, so an ASCII-encoded token would never match.
fn token_of(label: &str) -> Option<String> {
    if label.starts_with("xn--") {
        return None;
    }
    let t: String = label.chars().filter(|c| *c != '-').collect();
    (t.len() >= 3
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
    .then_some(t)
}

/// `name` with the hyphens inside its labels removed (internationalised labels kept), or
/// `None` if that changes nothing or does not give a valid name.
fn dehyphenated(name: &str) -> Option<String> {
    if !name.contains('-') {
        return None;
    }
    let v = name
        .split('.')
        .map(|l| {
            if l.starts_with("xn--") {
                l.to_owned()
            } else {
                l.replace('-', "")
            }
        })
        .collect::<Vec<_>>()
        .join(".");
    (v != name).then(|| normalize_domain(&v).ok()).flatten()
}

impl Watched {
    pub fn new(domains: &[String], extra_tokens: &[String]) -> Result<Self> {
        let mut owned = BTreeSet::new();
        let mut tokens = BTreeSet::new();
        for d in domains {
            let n = normalize_domain(d).map_err(|e| anyhow::anyhow!("--domain {d}: {e}"))?;
            let Some(p) = host_parts(&n) else {
                bail!("--domain {d}: not under a public suffix");
            };
            if p.registrable != p.host {
                bail!(
                    "--domain {d}: give the registrable domain ({}); its subdomains are covered",
                    p.registrable
                );
            }
            if let Some(t) = token_of(p.registrable_label) {
                tokens.insert(t);
            }
            owned.insert(p.registrable.to_owned());
        }
        for t in extra_tokens {
            let t = t.trim().to_ascii_lowercase();
            if token_of(&t).as_deref() != Some(t.as_str()) {
                bail!("--brand-token {t}: need at least 3 characters of a-z and 0-9");
            }
            tokens.insert(t);
        }
        if tokens.is_empty() {
            bail!(
                "no brand token: the domains' names are shorter than 3 characters or not plain \
                 ASCII; give one with --brand-token"
            );
        }
        let name = owned.iter().next().cloned().unwrap_or_default();
        Ok(Self {
            brand: Brand {
                name,
                tokens: tokens.into_iter().collect(),
                legitimate: owned.iter().cloned().collect(),
            },
            owned,
        })
    }

    /// A brand of the pinned brand table, as it is: its legitimate domains are the owned ones.
    pub fn from_brand(brand: &Brand) -> Self {
        Self {
            owned: brand
                .legitimate
                .iter()
                .filter_map(|d| normalize_domain(d).ok())
                .collect(),
            brand: brand.clone(),
        }
    }

    /// An engine that knows only this brand, plus the hosting-platform list.
    pub fn engine(&self) -> Engine {
        let hosting_platforms = HOSTING_PLATFORMS
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| normalize_domain(l).ok())
            .collect();
        Engine::new(EvidenceBundle {
            brands: vec![self.brand.clone()],
            hosting_platforms,
            ..EvidenceBundle::default()
        })
    }

    pub(crate) fn is_owned(&self, name: &str) -> bool {
        host_parts(name).is_some_and(|p| self.owned.contains(p.registrable))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    /// Only names under the watched domains.
    Own,
    /// At least one name that impersonates the brand.
    Lookalike,
    /// A name under a watched domain, and a public key that the signed list of own
    /// certificates does not sign for.
    Unauthorised,
}

/// One alerted certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alert {
    pub kind: AlertKind,
    /// One-line summary, as printed.
    pub text: String,
    pub lookalike_names: Vec<String>,
    pub own_names: Vec<String>,
    /// Every name on the certificate, at most [`MAX_ALERT_NAMES`].
    pub names: Vec<String>,
    pub names_total: usize,
    pub issuer: String,
    pub serial: String,
    /// Identifies the certificate, whichever entry it came from: SHA-256 of the issuer's DER
    /// name and the serial. A precertificate carries the final certificate's issuer and serial
    /// (RFC 6962 section 3.2).
    pub cert_key: String,
    /// Validity, in seconds since the Unix epoch.
    pub not_before: i64,
    pub not_after: i64,
    pub log: String,
    pub index: u64,
    pub precert: bool,
    /// The log's timestamp for the entry (ms): when the certificate was logged.
    pub logged_ms: u64,
    /// When this process found it (ms).
    pub seen_ms: u64,
    /// Highest engine risk score among the lookalike names (basis points).
    pub risk_score_bp: u16,
    pub codes: Vec<FindingCode>,
    /// The public key and the names under the watched domains, if there are any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_key: Option<OwnKey>,
    /// Network mode only: the verifier operators whose verified records re-scanned the
    /// certificate's tile and show the match. Empty for a certificate found by this node's own
    /// scan of a tile whose matches a record had capped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<Vec<Confirmation>>,
}

/// One verifier operator's confirmation of an alerted certificate's tile (network mode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub operator: String,
    /// The verifier's key id.
    pub verifier: String,
    pub task_id: String,
    /// Digest of the signed record's payload, as releases cite it.
    pub record: String,
    /// When the verifier signed the record (seconds since the epoch).
    pub verified_at: u64,
}

/// Formats milliseconds since the epoch as `YYYY-MM-DD HH:MM:SSZ` (UTC).
pub(crate) fn fmt_utc(ms: u64) -> String {
    let secs = ms / 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (H. Hinnant, "chrono-Compatible Low-Level Date
    // Algorithms").
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The common name of an issuer DN (`C=US, O=Let's Encrypt, CN=R11` gives `R11`), or the DN.
/// `s` with control characters and invisible or direction-changing ones escaped: certificates
/// are written by others, and a terminal acts on some of these.
pub(crate) fn printable(s: &str) -> String {
    let plain = |c: char| c == ' ' || c.is_ascii_graphic() || c.is_alphanumeric();
    s.chars()
        .map(|c| {
            if plain(c) {
                c.to_string()
            } else {
                c.escape_unicode().to_string()
            }
        })
        .collect()
}

pub(crate) fn issuer_short(dn: &str) -> &str {
    dn.split(", ")
        .find_map(|p| p.strip_prefix("CN="))
        .unwrap_or(dn)
}

/// The engine's brand signal for `name`: its risk score and finding codes.
fn brand_signal(engine: &Engine, name: &str) -> Signal {
    let a = engine.assess(name).ok()?;
    a.findings
        .iter()
        .any(|f| is_brand_signal(f.code))
        .then(|| (a.risk_score_bp, a.findings.iter().map(|f| f.code).collect()))
}

/// Whether a name outside the watched domains impersonates the brand: the engine's brand
/// signal for the name, or for the name with its hyphens removed, or the brand joined to words
/// that phishing pages use ([`joined`]). A name that becomes a watched name once its hyphens
/// are removed (`acme-corp.com` for `acmecorp.com`) counts as a near-miss spelling.
pub(crate) fn lookalike(engine: &Engine, watched: &Watched, name: &str) -> Signal {
    if let Some(s) = brand_signal(engine, name) {
        return Some(s);
    }
    let signal = |points: i32, code| Some((u16::try_from(points).unwrap_or(u16::MAX), vec![code]));
    if let Some(v) = dehyphenated(name) {
        if watched.is_owned(&v) {
            return signal(scoring::BRAND_LOOKALIKE, FindingCode::BrandLookalike);
        }
        if let Some(s) = brand_signal(engine, &v) {
            return Some(s);
        }
    }
    match joined(&host_parts(name)?, &watched.brand.tokens)? {
        Joined::Exact => signal(
            scoring::BRAND_IMPERSONATION,
            FindingCode::BrandImpersonation,
        ),
        Joined::NearMiss => signal(scoring::BRAND_LOOKALIKE, FindingCode::BrandLookalike),
    }
}

/// The risk score and finding codes of a name that impersonates the brand, or `None`.
pub(crate) type Signal = Option<(u16, Vec<FindingCode>)>;

/// Checks a certificate against the watched brand: `Ok(None)` if it names nothing of
/// interest, an error if it does not parse.
pub fn classify(
    engine: &Engine,
    watched: &Watched,
    report_own: bool,
    log: &str,
    e: &cybermesh_ct::Entry,
) -> Result<Option<Alert>, CtError> {
    classify_by(watched, report_own, log, e, |n| {
        lookalike(engine, watched, n)
    })
}

/// [`classify`], with `look` judging each name outside the watched domains.
pub fn classify_by(
    watched: &Watched,
    report_own: bool,
    log: &str,
    e: &cybermesh_ct::Entry,
    look: impl Fn(&str) -> Signal,
) -> Result<Option<Alert>, CtError> {
    let s = certificate_summary(e)?;
    let names: BTreeSet<String> = s
        .names
        .iter()
        .filter_map(|(n, _)| normalize_domain(n).ok())
        .collect();
    let mut own = Vec::new();
    let mut looks = Vec::new();
    let mut risk = 0u16;
    let mut codes = BTreeSet::new();
    for n in &names {
        if watched.is_owned(n) {
            own.push(n.clone());
        } else if let Some((bp, c)) = look(n) {
            looks.push(n.clone());
            risk = risk.max(bp);
            codes.extend(c);
        }
    }
    let own_key = OwnKey::of(&s, &e.der, &watched.owned);
    if let (true, Some(k)) = (own.is_empty(), &own_key) {
        // Only names that are not valid host names, such as `a_b.example.com`, or that cannot
        // be read.
        own.extend(k.names.iter().cloned());
    }
    let kind = if !looks.is_empty() {
        AlertKind::Lookalike
    } else if report_own && !own.is_empty() {
        AlertKind::Own
    } else {
        return Ok(None);
    };
    let shown = match kind {
        AlertKind::Lookalike => &looks,
        AlertKind::Own | AlertKind::Unauthorised => &own,
    };
    let more = names.len().saturating_sub(shown.len());
    let text = format!(
        "{} {} {}{} (issuer {}, logged {} in {log})",
        fmt_utc(e.timestamp),
        match kind {
            AlertKind::Lookalike => "LOOKALIKE",
            AlertKind::Own => "OWN",
            AlertKind::Unauthorised => "UNAUTHORISED",
        },
        shown.join(" "),
        if more > 0 {
            format!(" +{more} other names")
        } else {
            String::new()
        },
        issuer_short(&s.issuer),
        if e.kind == EntryKind::Precert {
            "as precertificate"
        } else {
            "as certificate"
        },
    );
    let mut h = Sha256::new();
    h.update(&s.issuer_der);
    h.update(s.serial_hex.as_bytes());
    Ok(Some(Alert {
        kind,
        text: printable(&text),
        lookalike_names: looks,
        own_names: own,
        names_total: names.len(),
        names: names.into_iter().take(MAX_ALERT_NAMES).collect(),
        issuer: s.issuer,
        serial: s.serial_hex,
        cert_key: hex::encode(h.finalize()),
        not_before: s.not_before,
        not_after: s.not_after,
        log: log.to_owned(),
        index: e.index,
        precert: e.kind == EntryKind::Precert,
        logged_ms: e.timestamp,
        seen_ms: now_ms(),
        risk_score_bp: risk,
        codes: codes.into_iter().collect(),
        own_key,
        confirmed_by: None,
    }))
}

/// Posts alerts to a webhook.
#[derive(Debug)]
pub struct Webhook {
    url: String,
    agent: ureq::Agent,
}

impl Webhook {
    /// Accepts `https://` URLs, and plain `http://` only to a loopback address or
    /// `localhost`. No user name or password in the URL.
    pub fn new(s: &str) -> Result<Self> {
        if s.bytes().any(|b| !b.is_ascii_graphic()) {
            bail!("--webhook: malformed URL");
        }
        let u = url::Url::parse(s).map_err(|_| anyhow::anyhow!("--webhook: malformed URL"))?;
        if !u.username().is_empty() || u.password().is_some() {
            bail!("--webhook: a user name or password in the URL is not allowed");
        }
        match (u.scheme(), u.host()) {
            ("https", Some(_)) => {}
            ("http", Some(url::Host::Ipv4(ip))) if ip.is_loopback() => {}
            ("http", Some(url::Host::Ipv6(ip))) if ip.is_loopback() => {}
            ("http", Some(url::Host::Domain("localhost"))) => {}
            ("http", _) => {
                bail!("--webhook: plain http is only allowed to a loopback host; use https")
            }
            _ => bail!("--webhook must be an https URL"),
        }
        Ok(Self {
            url: u.to_string(),
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(10))
                .redirects(0)
                .user_agent("cybermesh-brand-watch (+https://github.com/BAder82t/CyberMesh)")
                .build(),
        })
    }

    /// One delivery attempt; only a 2xx answer counts. The error never contains the URL,
    /// whose path often holds the webhook's secret.
    pub fn post_once(&self, body: &str) -> Result<(), String> {
        match self
            .agent
            .post(&self.url)
            .set("Content-Type", "application/json")
            .send_string(body)
        {
            Ok(r) if (200..300).contains(&r.status()) => Ok(()),
            Ok(r) => Err(format!("HTTP {}", r.status())),
            Err(ureq::Error::Status(code, _)) => Err(format!("HTTP {code}")),
            Err(ureq::Error::Transport(t)) => Err(t.kind().to_string()),
        }
    }
}

/// Sleeps up to `d`, returning early (with `false`) once `stop` is set.
fn sleep_unless_stopped(d: Duration, stop: &AtomicBool) -> bool {
    let t = Instant::now();
    while t.elapsed() < d {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    !stop.load(Ordering::Relaxed)
}

/// Delivers queued alerts until `stop` is set: three attempts each, one and two seconds
/// apart. Alerts still queued at the stop are recorded as one event.
pub(crate) fn deliver(
    hook: &Webhook,
    rx: &Receiver<Alert>,
    ctx: &Ctx,
    stop: &AtomicBool,
) -> Result<()> {
    loop {
        if stop.load(Ordering::Relaxed) {
            let left = rx.try_iter().count();
            if left > 0 {
                ctx.event(
                    "webhook",
                    "webhook_not_sent",
                    format!("{left} queued alerts not posted at shutdown"),
                )?;
            }
            return Ok(());
        }
        let alert = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(a) => a,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        };
        let body = serde_json::to_string(&alert)?;
        let mut result = hook.post_once(&body);
        for attempt in 1..3u64 {
            if result.is_ok() || !sleep_unless_stopped(Duration::from_secs(attempt), stop) {
                break;
            }
            result = hook.post_once(&body);
        }
        if let Err(e) = result {
            ctx.event(
                &alert.log,
                "webhook_failed",
                format!("certificate {}: {e}", alert.serial),
            )?;
        }
    }
}

/// `seen.jsonl`: one line per alerted certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeenLine {
    key: String,
    /// The certificate's `not_after` (seconds since the epoch).
    expires: i64,
}

/// Reads `seen.jsonl`, keeping keys of certificates that have not expired (with a grace
/// period). Lines torn by a crash do not parse and are skipped. If anything was dropped the
/// file is rewritten with the rest, so it does not grow without bound.
fn load_seen(path: &Path, now_secs: i64) -> Result<HashMap<String, i64>> {
    let mut seen = HashMap::new();
    if !path.exists() {
        return Ok(seen);
    }
    let mut dropped = 0usize;
    let f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    for line in BufReader::new(f).lines() {
        let line = line.with_context(|| format!("read {}", path.display()))?;
        match serde_json::from_str::<SeenLine>(&line) {
            Ok(l) if l.expires.saturating_add(SEEN_GRACE_SECS) >= now_secs => {
                seen.insert(l.key, l.expires);
            }
            _ => dropped += 1,
        }
    }
    if dropped > 0 {
        let mut out = Vec::new();
        for (key, expires) in &seen {
            serde_json::to_writer(
                &mut out,
                &SeenLine {
                    key: key.clone(),
                    expires: *expires,
                },
            )?;
            out.push(b'\n');
        }
        write(path, &out)?;
    }
    Ok(seen)
}

/// Everything the log threads share.
pub struct Ctx {
    pub engine: Engine,
    pub watched: Watched,
    pub report_own: bool,
    /// Keys of alerted certificates. Held while an alert is written, so no thread treats a
    /// certificate as alerted before its alert is on disk.
    seen: Mutex<HashMap<String, i64>>,
    seen_file: Jsonl,
    alerts: Jsonl,
    events: Jsonl,
    outbox: Option<SyncSender<Alert>>,
    /// The signed list of own certificates, if one is used.
    guard: Option<Guard>,
    quiet: bool,
    /// How far the scan of each log is, for `status.json`.
    pub(crate) status: Mutex<BTreeMap<String, crate::brand_status::LogStatus>>,
}

impl Ctx {
    pub fn open(dir: &Path, watched: Watched, report_own: bool) -> Result<Self> {
        fs::create_dir_all(dir.join("state"))?;
        let seen_path = dir.join("seen.jsonl");
        let now_secs = i64::try_from(now_ms() / 1000).unwrap_or(i64::MAX);
        let seen = load_seen(&seen_path, now_secs)?;
        Ok(Self {
            engine: watched.engine(),
            watched,
            report_own,
            seen: Mutex::new(seen),
            seen_file: Jsonl::open(&seen_path)?,
            alerts: Jsonl::open(&dir.join("alerts.jsonl"))?,
            events: Jsonl::open(&dir.join("events.jsonl"))?,
            outbox: None,
            guard: None,
            quiet: false,
            status: Mutex::new(BTreeMap::new()),
        })
    }

    /// Queues every new alert for a webhook delivery thread reading `rx`.
    pub(crate) fn with_webhook_queue(mut self) -> (Self, Receiver<Alert>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(WEBHOOK_QUEUE);
        self.outbox = Some(tx);
        (self, rx)
    }

    /// Checks own certificates against a signed list.
    pub(crate) fn with_guard(mut self, guard: Option<Guard>) -> Self {
        self.guard = guard;
        self
    }

    /// Takes one certificate that [`classify`] found: reports it, and checks it against the
    /// signed list. Own certificates are found for the list even if they are not reported.
    fn take(&self, a: &Alert) -> Result<()> {
        if a.kind != AlertKind::Own || self.report_own {
            self.report(a)?;
        }
        match &self.guard {
            Some(g) => g.note(self, a, now_ms()),
            None => Ok(()),
        }
    }

    /// Reads the signed list again if it changed, and reports what it did not sign for in time.
    fn check_own_certificates(&self) -> Result<()> {
        self.guard
            .as_ref()
            .map_or(Ok(()), |g| g.tick(self, now_ms()))
    }

    /// Whether an alert with this key was written before.
    pub(crate) fn was_reported(&self, key: &str) -> Result<bool> {
        Ok(self
            .seen
            .lock()
            .map_err(|_| anyhow::anyhow!("seen set poisoned"))?
            .contains_key(key))
    }

    #[cfg(test)]
    pub(crate) fn quiet(mut self) -> Self {
        self.quiet = true;
        self
    }

    /// Notes that the scan of `log` moved on, or has nothing left to do.
    fn scanned(&self, log: &str, next: u64, full: u64) -> Result<()> {
        self.status
            .lock()
            .map_err(|_| anyhow::anyhow!("status poisoned"))?
            .insert(
                log.to_owned(),
                crate::brand_status::LogStatus {
                    next_tile: Some(next),
                    tiles_behind: full.saturating_sub(next),
                    current_ms: now_ms(),
                },
            );
        Ok(())
    }

    pub(crate) fn event(&self, log: &str, kind: &str, detail: String) -> Result<()> {
        if !self.quiet {
            // A closed terminal must not stop the scan: the file is the record.
            let _ = writeln!(std::io::stderr(), "{log}: {kind}: {detail}");
        }
        self.events.write(&EventRecord {
            log: log.to_owned(),
            t_ms: now_ms(),
            kind: kind.to_owned(),
            detail,
        })
    }

    /// Records, prints and queues an alert, unless this certificate was already alerted.
    /// Returns whether it was new.
    pub fn report(&self, alert: &Alert) -> Result<bool> {
        let key = match alert.kind {
            AlertKind::Unauthorised => unauthorised_key(alert),
            AlertKind::Own | AlertKind::Lookalike => None,
        }
        .unwrap_or_else(|| alert.cert_key.clone());
        {
            let mut seen = self
                .seen
                .lock()
                .map_err(|_| anyhow::anyhow!("seen set poisoned"))?;
            if seen.contains_key(&key) {
                return Ok(false);
            }
            // The alert reaches disk before the key: a crash in between repeats the alert on
            // restart rather than losing it.
            self.alerts.write(alert)?;
            self.alerts.sync()?;
            self.seen_file.write(&SeenLine {
                key: key.clone(),
                expires: alert.not_after,
            })?;
            self.seen_file.sync()?;
            seen.insert(key, alert.not_after);
        }
        if !self.quiet {
            let _ = writeln!(std::io::stdout(), "{}", alert.text);
        }
        if let Some(tx) = &self.outbox {
            match tx.try_send(alert.clone()) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => self.event(
                    &alert.log,
                    "webhook_dropped",
                    format!("certificate {}: webhook queue full", alert.serial),
                )?,
                Err(TrySendError::Disconnected(_)) => self.event(
                    &alert.log,
                    "webhook_dropped",
                    format!("certificate {}: webhook delivery stopped", alert.serial),
                )?,
            }
        }
        Ok(true)
    }
}

/// `state/<log>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FollowState {
    log_id: String,
    /// Every tile below this one has been scanned and its alerts recorded.
    next: u64,
    head: Option<Head>,
}

/// What one poll did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PollOutcome {
    pub tiles: u64,
    pub caught_up: bool,
    /// A tile could not be read or proven.
    pub refused: bool,
}

/// Reads and proves the tiles in `range` with `parallel` threads, and hands them to `take` one
/// after the other in order, until it returns false or an error, or `stop` is set. Returns how
/// many it accepted. At most `parallel` tiles are read ahead of the one being taken, and
/// none with one thread, which is the caller's.
fn read_ahead(
    auth: &dyn LogAuthenticator,
    range: std::ops::Range<u64>,
    parallel: usize,
    stop: &AtomicBool,
    mut take: impl FnMut(u64, Result<Vec<cybermesh_ct::Entry>, Refusal>) -> Result<bool>,
) -> Result<u64> {
    let lanes = parallel.clamp(
        1,
        usize::try_from(range.end.saturating_sub(range.start))?.max(1),
    );
    if lanes == 1 {
        let mut taken = 0;
        for tile in range {
            if stop.load(Ordering::Relaxed) || !take(tile, proven_entries(auth, tile))? {
                break;
            }
            taken += 1;
        }
        return Ok(taken);
    }
    std::thread::scope(|scope| {
        // Thread i reads every `lanes`-th tile from the i-th on, so taking from the channels in
        // turn gives the tiles in order. A thread ends when its channel is dropped.
        let channels: Vec<_> = (0..lanes)
            .map(|lane| {
                let (tx, rx) = std::sync::mpsc::sync_channel(0);
                let mine = range.clone().skip(lane).step_by(lanes);
                scope.spawn(move || {
                    for tile in mine {
                        if stop.load(Ordering::Relaxed)
                            || tx.send(proven_entries(auth, tile)).is_err()
                        {
                            break;
                        }
                    }
                });
                rx
            })
            .collect();
        let mut taken = 0;
        for (tile, rx) in range.zip(channels.iter().cycle()) {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            // No answer: the thread saw `stop`.
            let Ok(entries) = rx.recv() else { break };
            if !take(tile, entries)? {
                break;
            }
            taken += 1;
        }
        Ok(taken)
    })
}

/// Follows one log for the brand.
pub struct Follower<'a> {
    info: CtLogInfo,
    src: &'a dyn TileSource,
    ctx: &'a Ctx,
    state_path: PathBuf,
    state: Option<FollowState>,
    backfill_tiles: u64,
    max_tiles_per_poll: u64,
    /// [`TAIL_AFTER`], except in tests.
    tail_after: Duration,
    /// When a tile was last scanned, or the last one was read while not full.
    moved: Instant,
    /// The entries of the log that were read beyond the full tiles, as a tree size.
    tail_read: u64,
}

impl<'a> Follower<'a> {
    pub fn new(
        info: CtLogInfo,
        src: &'a dyn TileSource,
        ctx: &'a Ctx,
        dir: &Path,
        backfill_tiles: u64,
        max_tiles_per_poll: u64,
    ) -> Result<Self> {
        let state_path = dir.join("state").join(format!("{}.json", info.log_id));
        let state = if state_path.exists() {
            let s: FollowState = read_json(&state_path)?;
            if s.log_id != info.log_id {
                bail!("{}: state is for log {}", state_path.display(), s.log_id);
            }
            Some(s)
        } else {
            None
        };
        Ok(Self {
            info,
            src,
            ctx,
            state_path,
            state,
            backfill_tiles,
            max_tiles_per_poll: max_tiles_per_poll.max(1),
            tail_after: TAIL_AFTER,
            moved: Instant::now(),
            tail_read: 0,
        })
    }

    #[cfg(test)]
    fn next_tile(&self) -> Option<u64> {
        self.state.as_ref().map(|s| s.next)
    }

    fn refused(&self, r: Refusal) -> Result<()> {
        self.ctx.event(&self.info.log_id, r.kind, r.detail)
    }

    fn persist(&self) -> Result<()> {
        if let Some(s) = &self.state {
            write_json(&self.state_path, s)?;
        }
        Ok(())
    }

    /// One poll: accept a new checkpoint, then scan up to `max_tiles_per_poll` new full tiles.
    /// Errors are local (disk) failures; network and log failures are events.
    pub fn poll_once(&mut self, stop: &AtomicBool) -> Result<PollOutcome> {
        let cp = match fetch_checkpoint(self.src, &self.info) {
            Ok(cp) => cp,
            Err(r) => {
                self.refused(r)?;
                return Ok(PollOutcome::default());
            }
        };
        let auth = cybermesh_ct::authenticator(self.src, cp.clone());
        if let Some(head) = self.state.as_ref().and_then(|s| s.head.as_ref())
            && let Err(r) = check_extends(&*auth, &head.checkpoint()?)
        {
            self.refused(r)?;
            return Ok(PollOutcome::default());
        }
        let full = cp.full_tiles();
        let backfill = self.backfill_tiles;
        let st = self.state.get_or_insert_with(|| FollowState {
            log_id: self.info.log_id.clone(),
            next: full.saturating_sub(backfill),
            head: None,
        });
        st.head = Some(Head::of(&cp));
        let mut next = st.next;
        self.persist()?;
        let end = full.min(next.saturating_add(self.max_tiles_per_poll));
        let parallel = match self.info.api {
            CtLogApi::Static => 1,
            CtLogApi::Rfc6962 => PARALLEL_TILES,
        };
        let mut refused = false;
        let tiles = read_ahead(&*auth, next..end, parallel, stop, |tile, entries| {
            let ok = self.scan_tile(tile, full, entries)?;
            refused |= !ok;
            Ok(ok)
        })?;
        next += tiles;
        if tiles > 0 {
            self.moved = Instant::now();
        }
        if next >= full {
            refused |= !self.scan_tail(&*auth)?;
            if !refused {
                self.ctx.scanned(&self.info.log_id, next, full)?;
            }
        }
        Ok(PollOutcome {
            tiles,
            caught_up: next >= full,
            refused,
        })
    }

    /// Checks the new entries after the last full tile, if that tile fills slowly. They are
    /// checked again with the full tile, which reports nothing twice. Returns false if they
    /// could not be read or proven.
    fn scan_tail(&mut self, auth: &dyn LogAuthenticator) -> Result<bool> {
        let cp = auth.checkpoint();
        let from = self.tail_read.max(cp.full_tiles() * 256);
        if cp.size <= from || self.moved.elapsed() < self.tail_after {
            return Ok(true);
        }
        match auth.tail() {
            Ok(entries) => {
                for e in entries.iter().filter(|e| e.index >= from) {
                    self.scan_entry(e)?;
                }
                self.tail_read = cp.size;
                self.moved = Instant::now();
                Ok(true)
            }
            Err(e) => {
                self.refused(Refusal {
                    kind: if matches!(e, CtError::Http(_) | CtError::NotFound(_)) {
                        "fetch_error"
                    } else {
                        "tile_unproven"
                    },
                    detail: format!("the entries after the last full tile: {e}"),
                })?;
                Ok(false)
            }
        }
    }

    /// Checks one proven entry. Returns whether its certificate could be read.
    fn scan_entry(&self, e: &cybermesh_ct::Entry) -> Result<bool> {
        match classify(
            &self.ctx.engine,
            &self.ctx.watched,
            self.ctx.report_own || self.ctx.guard.is_some(),
            &self.info.log_id,
            e,
        ) {
            Ok(Some(a)) => self.ctx.take(&a)?,
            Ok(None) => {}
            Err(_) => {
                for d in mentioned(&e.der, &self.ctx.watched.owned) {
                    self.ctx.event(
                        &self.info.log_id,
                        "own_certificate_unparsed",
                        format!("entry {} contains {d} but cannot be read", e.index),
                    )?;
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Checks the entries of the proven tile `tile` and moves past it. Returns whether to go on:
    /// not after a tile that was refused.
    fn scan_tile(
        &mut self,
        tile: u64,
        full: u64,
        entries: Result<Vec<cybermesh_ct::Entry>, Refusal>,
    ) -> Result<bool> {
        let entries = match entries {
            Ok(e) => e,
            Err(r) => {
                self.refused(r)?;
                return Ok(false);
            }
        };
        let mut unparsed = 0usize;
        for e in &entries {
            if !self.scan_entry(e)? {
                unparsed += 1;
            }
        }
        if unparsed > 0 {
            self.ctx.event(
                &self.info.log_id,
                "certificates_unparsed",
                format!(
                    "data tile {tile}: {unparsed} of {} entries not checked",
                    entries.len()
                ),
            )?;
        }
        if let Some(s) = self.state.as_mut() {
            s.next = tile + 1;
        }
        self.persist()?;
        self.ctx.scanned(&self.info.log_id, tile + 1, full)?;
        Ok(true)
    }

    /// Polls until `stop` is set.
    pub fn run(&mut self, stop: &AtomicBool, poll: Duration) -> Result<()> {
        while !stop.load(Ordering::Relaxed) {
            let t = Instant::now();
            let o = self.poll_once(stop)?;
            let wait = if o.caught_up || o.tiles == 0 {
                Some(poll)
            } else {
                // A log that refuses some requests gets a pause rather than more of them.
                o.refused.then_some(AFTER_REFUSAL.min(poll))
            };
            if let Some(wait) = wait {
                let t = if o.caught_up || o.tiles == 0 {
                    t
                } else {
                    Instant::now()
                };
                while t.elapsed() < wait && !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(200).min(poll));
                }
            }
        }
        Ok(())
    }
}

/// The logs to follow: those `--log` names in the `--logs` file or the built-in lists, or, if
/// it names none, the whole file or the defaults at `now_ms`.
fn select_logs(list: Option<&Path>, ids: &[String], now_ms: u64) -> Result<Vec<CtLogInfo>> {
    let all: Vec<CtLogInfo> = match list {
        Some(p) => read_json(p)?,
        None if ids.is_empty() => log_coverage::default_logs(now_ms)?,
        None => log_coverage::known_logs()?,
    };
    let mut seen = BTreeSet::new();
    for l in &all {
        l.validate().map_err(|e| anyhow::anyhow!("log list: {e}"))?;
        if !seen.insert(l.log_id.as_str()) {
            bail!("log list: log id {} appears twice", l.log_id);
        }
    }
    if ids.is_empty() {
        if all.is_empty() {
            bail!("the log list is empty");
        }
        return Ok(all);
    }
    let mut out: Vec<CtLogInfo> = Vec::new();
    for id in ids {
        if out.iter().any(|l| &l.log_id == id) {
            continue;
        }
        let l = all.iter().find(|l| &l.log_id == id).ok_or_else(|| {
            anyhow::anyhow!(
                "--log {id} is not in the log list (available: {})",
                all.iter()
                    .map(|l| l.log_id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
        out.push(l.clone());
    }
    Ok(out)
}

pub fn run(a: &BrandWatchArgs) -> Result<()> {
    if !a.records.is_empty() {
        return crate::brand_watch_network::run(a);
    }
    let watched = Watched::new(&a.domains, &a.tokens)?;
    let logs = if a.full_coverage {
        log_coverage::full_coverage_logs(now_ms())?
    } else {
        select_logs(a.logs.as_deref(), &a.log_ids, now_ms())?
    };
    let webhook = a.webhook.as_deref().map(Webhook::new).transpose()?;
    let ctx = Ctx::open(&a.out, watched, !a.no_own)?;
    let guard = match (&a.own_certs, &a.own_certs_root) {
        (Some(list), Some(root)) => Some(Guard::open(
            list,
            root,
            &a.out,
            a.own_certs_wait.saturating_mul(60_000),
        )?),
        _ => None,
    };
    let ctx = ctx.with_guard(guard);
    let (ctx, outbox) = if webhook.is_some() {
        let (c, rx) = ctx.with_webhook_queue();
        (c, Some(rx))
    } else {
        (ctx, None)
    };
    // After the webhook queue exists: what the last run left waiting may be due.
    ctx.check_own_certificates()?;
    eprintln!(
        "watching {} (brand tokens: {}) in {} CT logs: {}",
        ctx.watched
            .owned
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", "),
        ctx.watched.brand.tokens.join(", "),
        logs.len(),
        logs.iter()
            .map(|l| l.log_id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    eprintln!("{}", Coverage::of(&logs, now_ms())?.describe(true));
    for t in &ctx.watched.brand.tokens {
        if t.len() < SHORT_TOKEN {
            eprintln!(
                "warning: the brand token {t} is short: every name with {t} as a word part \
                 will be reported"
            );
        }
    }
    eprintln!(
        "alerts are printed here and written to {}; stop with Ctrl-C",
        a.out.join("alerts.jsonl").display()
    );
    let status = crate::brand_status::Writer::start(&a.out, &ctx, &logs)?;
    let stop = Arc::new(AtomicBool::new(false));
    stop_on_signal(&stop);
    let sources: Vec<Box<dyn TileSource>> = logs
        .iter()
        .map(|i| {
            cybermesh_ct::http::open_log_as(i, Duration::from_secs(30), a.log_contact.as_ref())
        })
        .collect::<Result<_, _>>()?;
    let poll = Duration::from_secs(a.poll_secs.max(1));
    let t0 = Instant::now();
    let result = std::thread::scope(|scope| -> Result<()> {
        let _guard = StopOnPanic(&stop);
        let delivery = match (&webhook, outbox) {
            (Some(hook), Some(rx)) => {
                let (ctx, stop) = (&ctx, &stop);
                Some(scope.spawn(move || deliver(hook, &rx, ctx, stop)))
            }
            _ => None,
        };
        let mut handles = Vec::new();
        for (info, src) in logs.iter().zip(&sources) {
            let (ctx, stop, out) = (&ctx, &stop, &a.out);
            let info = info.clone();
            let (backfill, max) = (a.backfill_tiles, a.max_tiles_per_poll);
            handles.push(scope.spawn(move || -> Result<()> {
                let _guard = StopOnPanic(stop);
                let id = info.log_id.clone();
                let r = Follower::new(info, &**src, ctx, out, backfill, max)
                    .and_then(|mut f| f.run(stop, poll));
                if r.is_err() {
                    // A local failure stops every log, so the run ends in a consistent state.
                    stop.store(true, Ordering::Relaxed);
                }
                r.with_context(|| format!("log {id}"))
            }));
        }
        let mut status_due = Instant::now();
        let mut guard_err = None;
        while handles.iter().any(|h| !h.is_finished()) {
            std::thread::sleep(Duration::from_millis(500));
            if Instant::now() >= status_due {
                // A status that cannot be written goes stale, which brand-status reports.
                let _ = status.write(&ctx);
                status_due = Instant::now() + STATUS_EVERY;
                if let Err(e) = ctx.check_own_certificates() {
                    // As for a log: a local failure stops the run, rather than the check alone.
                    stop.store(true, Ordering::Relaxed);
                    guard_err.get_or_insert(e);
                }
            }
            if a.duration_secs
                .is_some_and(|d| t0.elapsed() >= Duration::from_secs(d))
            {
                stop.store(true, Ordering::Relaxed);
            }
        }
        let _ = status.write(&ctx);
        // Every follower has stopped, so `stop` is set and delivery ends too.
        stop.store(true, Ordering::Relaxed);
        let mut first_err = guard_err;
        let joined = handles
            .into_iter()
            .map(|h| h.join())
            .chain(delivery.map(|h| h.join().map(|r| r.context("webhook delivery"))));
        for r in joined {
            match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    first_err.get_or_insert(e);
                }
                Err(_) => {
                    first_err.get_or_insert(anyhow::anyhow!("a thread panicked"));
                }
            }
        }
        first_err.map_or(Ok(()), Err)
    });
    if let Some(n) = ctx.guard.as_ref().map(Guard::waiting).filter(|n| *n > 0) {
        eprintln!(
            "{n} certificates wait for a signature; the next run reports those not signed for"
        );
    }
    result
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::sync::RwLock;

    use cybermesh_ct::mock::{MockEntry, MockLog};

    use super::*;

    /// A mock log that tests can grow or replace between polls.
    struct Shared(Arc<RwLock<MockLog>>);

    impl TileSource for Shared {
        fn data_tile(&self, n: u64) -> Result<Vec<u8>, CtError> {
            self.0.read().unwrap().data_tile(n)
        }
        fn partial_data_tile(&self, n: u64, width: u8) -> Result<Vec<u8>, CtError> {
            self.0.read().unwrap().partial_data_tile(n, width)
        }
        fn hash_tile(&self, level: u8, n: u64, width: Option<u8>) -> Result<Vec<u8>, CtError> {
            self.0.read().unwrap().hash_tile(level, n, width)
        }
        fn checkpoint(&self) -> Result<String, CtError> {
            self.0.read().unwrap().checkpoint()
        }
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    /// `tiles` full tiles of unrelated names, with `extra` placed at the given indexes.
    fn entries(tiles: usize, offset: usize, extra: &[(usize, &str)]) -> Vec<MockEntry> {
        let mut e: Vec<MockEntry> = (0..tiles * 256)
            .map(|i| MockEntry {
                names: vec![format!("host{}.filler-site.org", offset + i)],
                precert: i % 3 == 0,
            })
            .collect();
        for (i, name) in extra {
            e[*i].names = vec![(*name).to_owned()];
        }
        e
    }

    fn acme() -> Watched {
        Watched::new(&s(&["acmecorp.com"]), &[]).unwrap()
    }

    #[test]
    fn an_own_name_that_is_no_host_name_is_still_an_own_certificate() {
        let w = acme();
        let a = classify(&w.engine(), &w, true, "mock", &one("a_b..acmecorp.com"))
            .unwrap()
            .unwrap();
        assert_eq!(a.kind, AlertKind::Own);
        assert_eq!(a.own_names, s(&["a_b..acmecorp.com"]));
    }

    fn one(name: &str) -> cybermesh_ct::Entry {
        let log = MockLog::build("mock.example/one", &entries(1, 0, &[(3, name)])).unwrap();
        log.entries(0).unwrap().0.swap_remove(3)
    }

    fn alerts(dir: &Path) -> Vec<Alert> {
        fs::read_to_string(dir.join("alerts.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn events(dir: &Path) -> Vec<EventRecord> {
        fs::read_to_string(dir.join("events.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn the_brand_comes_from_the_registrable_domains() {
        let w = Watched::new(&s(&["Acme-Corp.co.uk", "acmecorp.com"]), &[]).unwrap();
        assert_eq!(w.brand.tokens, s(&["acmecorp"]));
        assert_eq!(w.brand.legitimate, s(&["acme-corp.co.uk", "acmecorp.com"]));
        assert!(w.is_owned("vpn.acme-corp.co.uk"));
        assert!(!w.is_owned("acme-corp.co.uk.evil.net"));

        let e = Watched::new(&s(&["www.acmecorp.com"]), &[]).unwrap_err();
        assert!(e.to_string().contains("(acmecorp.com)"), "{e}");
        let e = Watched::new(&s(&["ab.com"]), &[]).unwrap_err();
        assert!(e.to_string().contains("--brand-token"), "{e}");
        let w = Watched::new(&s(&["ab.com"]), &s(&["abtrade"])).unwrap();
        assert_eq!(w.brand.tokens, s(&["abtrade"]));
        assert!(Watched::new(&s(&["ab.com"]), &s(&["ab"])).is_err());
        assert!(Watched::new(&s(&["ab.com"]), &s(&["a-b-c"])).is_err());

        // An internationalised name gives no usable token: one must be given.
        let e = Watched::new(&s(&["bücher.de"]), &[]).unwrap_err();
        assert!(e.to_string().contains("--brand-token"), "{e}");
        let w = Watched::new(&s(&["bücher.de"]), &s(&["buecher"])).unwrap();
        assert_eq!(w.owned, BTreeSet::from(["xn--bcher-kva.de".to_owned()]));
    }

    #[test]
    fn a_certificate_nobody_signed_for_is_reported_across_restarts_and_with_no_own() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root.json");
        let key = cybermesh_crypto::SecretKey::from_seed(&[7; 32]).public_key();
        let r = serde_json::json!({"network_id": "acme", "threshold": 1, "keys": [key.to_hex()]});
        fs::write(&root, r.to_string()).unwrap();
        let out = dir.path().join("out");
        let open = |guarded: bool| {
            let ctx = Ctx::open(&out, acme(), false).unwrap().quiet();
            let list = dir.path().join("list.json");
            ctx.with_guard(
                guarded
                    .then(|| Guard::open(&list, &root, &out, crate::own_certs::GRACE_MS).unwrap()),
            )
        };
        let names = [(3, "vpn.acmecorp.com"), (9, "acmecorp-login.net")];
        let log = MockLog::build("mock.example/own", &entries(1, 0, &names)).unwrap();
        let (info, src) = (
            log.log_info("mock", "http://127.0.0.1/"),
            Shared(Arc::new(RwLock::new(log))),
        );
        let stop = AtomicBool::new(false);
        {
            let ctx = open(true);
            Follower::new(info, &src, &ctx, &out, 10, 10)
                .unwrap()
                .poll_once(&stop)
                .unwrap();
            ctx.check_own_certificates().unwrap();
            // Within the grace period: only the lookalike, as `--no-own` asks.
            assert_eq!(alerts(&out).len(), 1);
        }
        let late = now_ms() + crate::own_certs::GRACE_MS;
        for _ in 0..2 {
            let ctx = open(true);
            ctx.guard.as_ref().unwrap().tick(&ctx, late).unwrap();
        }
        let a = alerts(&out);
        assert_eq!(a.len(), 2);
        assert_eq!(a[1].kind, AlertKind::Unauthorised);
        assert!(a[1].text.contains("no valid signed list"), "{}", a[1].text);
        assert!(events(&out).iter().any(|e| e.kind == "own_list_refused"));
    }

    #[test]
    fn reports_lookalikes_and_own_certificates_and_nothing_else() {
        let log = MockLog::build(
            "mock.example/brand",
            &entries(
                1,
                0,
                &[
                    (3, "acmec0rp-login.com"),
                    (4, "vpn.acmecorp.com"),
                    (5, "acmecorp.example.net"),
                    (6, "unrelated.example.org"),
                ],
            ),
        )
        .unwrap();
        let (es, _) = log.entries(0).unwrap();
        let w = acme();
        let eng = w.engine();
        let got: Vec<(u64, AlertKind, Vec<String>)> = es
            .iter()
            .filter_map(|e| classify(&eng, &w, true, "mock", e).unwrap())
            .map(|a| {
                let names = match a.kind {
                    AlertKind::Lookalike => a.lookalike_names,
                    AlertKind::Own | AlertKind::Unauthorised => a.own_names,
                };
                (a.index, a.kind, names)
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (3, AlertKind::Lookalike, s(&["acmec0rp-login.com"])),
                (4, AlertKind::Own, s(&["vpn.acmecorp.com"])),
                (5, AlertKind::Lookalike, s(&["acmecorp.example.net"])),
            ]
        );
        // `--no-own` drops the certificate for the organisation's own name.
        assert!(classify(&eng, &w, false, "mock", &es[4]).unwrap().is_none());
        assert!(classify(&eng, &w, false, "mock", &es[3]).unwrap().is_some());

        let a = classify(&eng, &w, true, "mock", &es[3]).unwrap().unwrap();
        assert!(
            a.text.contains("LOOKALIKE acmec0rp-login.com"),
            "{}",
            a.text
        );
        assert!(a.codes.contains(&FindingCode::BrandLookalike));
        assert!(a.risk_score_bp > 0);
        assert_eq!(a.logged_ms, es[3].timestamp);
        assert_eq!(a.cert_key.len(), 64);
    }

    #[test]
    fn hyphenated_spellings_are_caught() {
        let w = acme();
        let eng = w.engine();
        let flagged = |name: &str| {
            classify(&eng, &w, true, "mock", &one(name))
                .unwrap()
                .filter(|a| a.kind == AlertKind::Lookalike)
                .map(|a| a.lookalike_names)
        };
        // The engine alone misses these: no hyphen-separated part equals the token.
        assert!(brand_signal(&eng, "acme-corp-login.net").is_none());
        assert_eq!(
            flagged("acme-corp-login.net"),
            Some(s(&["acme-corp-login.net"]))
        );
        assert_eq!(
            flagged("acme-corp.evil.net"),
            Some(s(&["acme-corp.evil.net"]))
        );
        // A hyphen inserted into the watched domain itself.
        let a = classify(&eng, &w, true, "mock", &one("acme-corp.com"))
            .unwrap()
            .unwrap();
        assert_eq!(a.kind, AlertKind::Lookalike);
        assert_eq!(a.codes, vec![FindingCode::BrandLookalike]);
        assert_eq!(
            flagged("shop.acme-corp.com"),
            Some(s(&["shop.acme-corp.com"]))
        );
        // Unrelated hyphenated names stay quiet.
        assert_eq!(flagged("my-favourite-shop.example.org"), None);

        // A hyphenated brand: its token has no hyphen, its lookalikes often do.
        let w = Watched::new(&s(&["acme-corp.co.uk"]), &[]).unwrap();
        let eng = w.engine();
        let a = classify(&eng, &w, true, "mock", &one("acme-corp-secure.com"))
            .unwrap()
            .unwrap();
        assert_eq!(a.kind, AlertKind::Lookalike);
        assert_eq!(
            classify(&eng, &w, true, "mock", &one("www.acme-corp.co.uk"))
                .unwrap()
                .unwrap()
                .kind,
            AlertKind::Own
        );
    }

    #[test]
    fn brands_joined_to_words_are_alerted() {
        let codes = |domain: &str, name: &str| {
            let w = Watched::new(&s(&[domain]), &[]).unwrap();
            classify(&w.engine(), &w, true, "mock", &one(name))
                .unwrap()
                .map(|a| (a.kind, a.codes))
        };
        // The engine alone misses both.
        let w = Watched::new(&s(&["asda.com"]), &[]).unwrap();
        assert!(brand_signal(&w.engine(), "asdalogin.net").is_none());
        assert_eq!(
            codes("asda.com", "asdalogin.net"),
            Some((AlertKind::Lookalike, vec![FindingCode::BrandImpersonation]))
        );
        assert_eq!(
            codes("paypal.com", "apypallogin.net"),
            Some((AlertKind::Lookalike, vec![FindingCode::BrandLookalike]))
        );
        assert_eq!(codes("ing.com", "onlinebanking.net"), None);
        // A watched domain's own names stay the organisation's own.
        assert_eq!(
            codes("asda.com", "asdalogin.asda.com").map(|c| c.0),
            Some(AlertKind::Own)
        );
    }

    #[test]
    fn a_certificate_is_alerted_once() {
        let e = one("acmec0rp.net");
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::open(dir.path(), acme(), true).unwrap().quiet();
        let a = classify(&ctx.engine, &ctx.watched, true, "log-a", &e)
            .unwrap()
            .unwrap();
        // The same certificate seen again, here as if from another log.
        let mut b = a.clone();
        b.log = "log-b".into();
        assert!(ctx.report(&a).unwrap());
        assert!(!ctx.report(&b).unwrap());
        drop(ctx);
        // Also after a restart.
        let ctx = Ctx::open(dir.path(), acme(), true).unwrap().quiet();
        assert!(!ctx.report(&a).unwrap());
        assert_eq!(alerts(dir.path()).len(), 1);
    }

    #[test]
    fn seen_keys_of_expired_certificates_are_dropped_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("seen.jsonl");
        let now = 2_000_000_000i64;
        let line = |k: &str, exp: i64| {
            serde_json::to_string(&SeenLine {
                key: k.into(),
                expires: exp,
            })
            .unwrap()
        };
        fs::write(
            &p,
            format!(
                "{}\n{}\n{}\n{{\"key\":\"torn",
                line("live", now + 86_400),
                line("in-grace", now - 86_400),
                line("expired", now - SEEN_GRACE_SECS - 1),
            ),
        )
        .unwrap();
        let seen = load_seen(&p, now).unwrap();
        let mut keys: Vec<&str> = seen.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["in-grace", "live"]);
        // The file was compacted to what was kept.
        let again = load_seen(&p, now).unwrap();
        assert_eq!(again, seen);
        assert_eq!(fs::read_to_string(&p).unwrap().lines().count(), 2);
    }

    #[test]
    fn follows_growth_and_resumes_without_repeating_or_losing_an_alert() {
        let log = Arc::new(RwLock::new(
            MockLog::build(
                "mock.example/grow",
                &entries(2, 0, &[(10, "acmecorp-secure.com")]),
            )
            .unwrap(),
        ));
        let info = log.read().unwrap().log_info("mock", "http://127.0.0.1:1/");
        let src = Shared(log.clone());
        let dir = tempfile::tempdir().unwrap();
        let stop = AtomicBool::new(false);
        {
            let ctx = Ctx::open(dir.path(), acme(), true).unwrap().quiet();
            let mut f = Follower::new(info.clone(), &src, &ctx, dir.path(), 2, 256).unwrap();
            let o = f.poll_once(&stop).unwrap();
            assert_eq!(o.tiles, 2);
            assert!(o.caught_up);
        }
        log.write()
            .unwrap()
            .extend(&entries(2, 512, &[(300, "acmecorp-login.net")]))
            .unwrap();
        {
            // A restart: `--backfill-tiles` applies only to a new run.
            let ctx = Ctx::open(dir.path(), acme(), true).unwrap().quiet();
            let mut f = Follower::new(info, &src, &ctx, dir.path(), 100, 1).unwrap();
            assert_eq!(f.next_tile(), Some(2));
            while !f.poll_once(&stop).unwrap().caught_up {}
            assert_eq!(f.next_tile(), Some(4));
        }
        let got: Vec<(u64, Vec<String>)> = alerts(dir.path())
            .into_iter()
            .map(|a| (a.index, a.lookalike_names))
            .collect();
        assert_eq!(
            got,
            vec![
                (10, s(&["acmecorp-secure.com"])),
                (812, s(&["acmecorp-login.net"]))
            ]
        );
        assert!(events(dir.path()).is_empty(), "{:?}", events(dir.path()));
    }

    #[test]
    fn a_new_run_starts_at_the_end_of_the_log_by_default() {
        let log =
            MockLog::build("mock.example/end", &entries(2, 0, &[(10, "acmec0rp.net")])).unwrap();
        let info = log.log_info("mock", "http://127.0.0.1:1/");
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::open(dir.path(), acme(), true).unwrap().quiet();
        let mut f = Follower::new(info, &log, &ctx, dir.path(), 0, 256).unwrap();
        let o = f.poll_once(&AtomicBool::new(false)).unwrap();
        assert_eq!(o.tiles, 0);
        assert!(o.caught_up);
        assert_eq!(f.next_tile(), Some(2));
        assert!(alerts(dir.path()).is_empty());
    }

    #[test]
    fn a_rewritten_history_is_refused_and_never_scanned() {
        let log = Arc::new(RwLock::new(
            MockLog::build("mock.example/fork", &entries(1, 0, &[])).unwrap(),
        ));
        let info = log.read().unwrap().log_info("mock", "http://127.0.0.1:1/");
        let src = Shared(log.clone());
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::open(dir.path(), acme(), true).unwrap().quiet();
        let stop = AtomicBool::new(false);
        let mut f = Follower::new(info, &src, &ctx, dir.path(), 1, 256).unwrap();
        assert_eq!(f.poll_once(&stop).unwrap().tiles, 1);

        // A different, larger tree under the same key (mock certificates differ per build).
        *log.write().unwrap() = MockLog::build(
            "mock.example/fork",
            &entries(2, 0, &[(300, "acmecorp-verify.com")]),
        )
        .unwrap();
        assert_eq!(f.poll_once(&stop).unwrap().tiles, 0);
        assert_eq!(f.next_tile(), Some(1));
        assert_eq!(events(dir.path())[0].kind, "inconsistent_checkpoint");
        assert!(alerts(dir.path()).is_empty());
    }

    /// A log whose data tile 1 cannot be fetched.
    struct Stuck(MockLog);

    impl TileSource for Stuck {
        fn data_tile(&self, n: u64) -> Result<Vec<u8>, CtError> {
            if n == 1 {
                return Err(CtError::Http("503".to_owned()));
            }
            self.0.data_tile(n)
        }
        fn hash_tile(&self, level: u8, n: u64, width: Option<u8>) -> Result<Vec<u8>, CtError> {
            self.0.hash_tile(level, n, width)
        }
        fn checkpoint(&self) -> Result<String, CtError> {
            self.0.checkpoint()
        }
    }

    #[test]
    fn a_tile_that_cannot_be_fetched_leaves_the_status_old() {
        let log = MockLog::build("mock.example/stuck", &entries(3, 0, &[])).unwrap();
        let info = log.log_info("mock", "http://127.0.0.1:1/");
        let src = Stuck(log);
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::open(dir.path(), acme(), true).unwrap().quiet();
        let stop = AtomicBool::new(false);
        let mut f = Follower::new(info, &src, &ctx, dir.path(), 3, 256).unwrap();
        assert_eq!(f.poll_once(&stop).unwrap().tiles, 1);
        let first = ctx.status.lock().unwrap()["mock"].clone();
        assert_eq!((first.next_tile, first.tiles_behind), (Some(1), 2));
        // The checkpoint is still accepted and saved, but that is not a moving scan.
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(f.poll_once(&stop).unwrap().tiles, 0);
        assert_eq!(ctx.status.lock().unwrap()["mock"], first);
    }

    /// A loopback server answering each request with the next status in `statuses`, and
    /// returning the bodies it received.
    fn hook_server(statuses: Vec<u16>) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let h = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            for status in statuses {
                let mut req = server.recv().unwrap();
                let mut body = String::new();
                req.as_reader().read_to_string(&mut body).unwrap();
                assert_eq!(req.method().to_string(), "POST");
                bodies.push(body);
                req.respond(tiny_http::Response::empty(status)).unwrap();
            }
            bodies
        });
        (port, h)
    }

    #[test]
    fn the_webhook_receives_the_alert_off_the_scan_thread() {
        // The first attempt is refused, the retry succeeds.
        let (port, server) = hook_server(vec![503, 200]);
        let dir = tempfile::tempdir().unwrap();
        let hook = Webhook::new(&format!("http://127.0.0.1:{port}/secret-token")).unwrap();
        let (ctx, rx) = Ctx::open(dir.path(), acme(), true)
            .unwrap()
            .quiet()
            .with_webhook_queue();
        let a = classify(
            &ctx.engine,
            &ctx.watched,
            true,
            "mock",
            &one("acmec0rp.net"),
        )
        .unwrap()
        .unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let (c, st) = (&ctx, &stop);
            let d = scope.spawn(move || deliver(&hook, &rx, c, st));
            assert!(ctx.report(&a).unwrap());
            let bodies = server.join().unwrap();
            assert_eq!(bodies.len(), 2);
            let posted: Alert = serde_json::from_str(&bodies[1]).unwrap();
            assert_eq!(posted, a);
            stop.store(true, Ordering::Relaxed);
            d.join().unwrap().unwrap();
        });
        assert!(events(dir.path()).is_empty(), "{:?}", events(dir.path()));
    }

    #[test]
    fn webhook_failures_are_events_without_the_url() {
        let (port, server) = hook_server(vec![500, 500, 302]);
        let hook = Webhook::new(&format!("http://127.0.0.1:{port}/secret-token")).unwrap();
        let body = "{}";
        assert_eq!(hook.post_once(body).unwrap_err(), "HTTP 500");
        assert_eq!(hook.post_once(body).unwrap_err(), "HTTP 500");
        // A redirect is not a delivery.
        assert_eq!(hook.post_once(body).unwrap_err(), "HTTP 302");
        server.join().unwrap();
        // Nothing listens any more: a transport error, also without the URL.
        let e = hook.post_once(body).unwrap_err();
        assert!(
            !e.contains("secret-token") && !e.contains("127.0.0.1"),
            "{e}"
        );
    }

    #[test]
    fn webhook_urls_must_be_https_or_loopback() {
        assert!(Webhook::new("https://hooks.example.com/x").is_ok());
        assert!(Webhook::new("http://127.0.0.1:8080/x").is_ok());
        assert!(Webhook::new("http://localhost/x").is_ok());
        assert!(Webhook::new("http://[::1]:8080/x").is_ok());
        assert!(Webhook::new("http://hooks.example.com/x").is_err());
        assert!(Webhook::new("http://127.0.0.1.evil.net/x").is_err());
        // User information would send the request elsewhere.
        assert!(Webhook::new("http://localhost:@evil.example/x").is_err());
        assert!(Webhook::new("http://127.0.0.1:80@evil.example/x").is_err());
        assert!(Webhook::new("https://user:pass@hooks.example.com/x").is_err());
        assert!(Webhook::new("ftp://example.com/").is_err());
        assert!(Webhook::new("https://").is_err());
        assert!(Webhook::new("https://example.com/a b").is_err());
    }

    #[test]
    fn a_slow_log_is_read_to_its_end() {
        let some = |n: usize, at: usize, name: &str| {
            let mut e = entries(1, 0, &[(at, name)]);
            e.truncate(n);
            e
        };
        let log = MockLog::build("mock.example/slow", &entries(2, 0, &[])).unwrap();
        let info = log.log_info("slow", "http://127.0.0.1/");
        let log = Arc::new(RwLock::new(log));
        let src = Shared(log.clone());
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::open(dir.path(), acme(), true).unwrap().quiet();
        let mut f = Follower::new(info, &src, &ctx, dir.path(), 0, 64).unwrap();
        let stop = AtomicBool::new(false);
        f.poll_once(&stop).unwrap();
        let indexes = || -> Vec<u64> { alerts(dir.path()).iter().map(|a| a.index).collect() };

        // 20 entries do not fill a tile: they are read once the log was quiet for long enough.
        let add = |e: &[MockEntry]| log.write().unwrap().extend(e).unwrap();
        add(&some(20, 7, "vpn.acmecorp.com"));
        f.poll_once(&stop).unwrap();
        assert!(indexes().is_empty());
        f.tail_after = Duration::ZERO;
        f.poll_once(&stop).unwrap();
        assert_eq!(indexes(), [519]);
        // The position stays at the full tile, and only new entries are checked after that.
        assert_eq!((f.next_tile(), f.tail_read), (Some(2), 532));
        add(&some(10, 9, "mail.acmecorp.com"));
        f.poll_once(&stop).unwrap();
        assert_eq!(indexes(), [519, 541]);

        // Entries that are not in the signed tree are refused, and the log is not current.
        let path = cybermesh_ct::tile::partial_data_tile_path(2, 40);
        add(&some(10, 3, "www.acmecorp.com"));
        let good = log.read().unwrap().files[&path].clone();
        let other = MockLog::build("mock.example/other", &entries(3, 0, &[])).unwrap();
        let mut e = other.files[&cybermesh_ct::tile::data_tile_path(2)].clone();
        e.truncate(good.len());
        log.write().unwrap().replace_file(&path, e);
        ctx.status.lock().unwrap().clear();
        let o = f.poll_once(&stop).unwrap();
        assert!(o.refused && o.caught_up);
        assert!(ctx.status.lock().unwrap().is_empty());
        assert_eq!(events(dir.path()).len(), 1);
        assert_eq!(indexes(), [519, 541]);
        log.write().unwrap().replace_file(&path, good);

        // The full tile brings what is missing and repeats nothing.
        add(&some(216, 100, "x.acmecorp.com"));
        let o = f.poll_once(&stop).unwrap();
        assert_eq!((o.tiles, o.refused), (1, false));
        assert_eq!(indexes(), [519, 541, 545, 652]);
        assert_eq!(f.next_tile(), Some(3));
    }

    /// A classic log that answers some requests late, so tiles arrive out of order, and counts
    /// how often entries were asked for. Entries from `broken` on cannot be read.
    struct Uneven {
        log: cybermesh_ct::mock::MockRfc6962Log,
        broken: Arc<std::sync::atomic::AtomicU64>,
        asked: Arc<Mutex<Vec<u64>>>,
    }

    impl cybermesh_ct::rfc6962::LogApi for Uneven {
        fn get_sth(&self) -> Result<cybermesh_ct::rfc6962::Sth, CtError> {
            self.log.get_sth()
        }
        fn get_entries(&self, start: u64, end: u64) -> Result<Vec<Vec<u8>>, CtError> {
            self.asked.lock().unwrap().push(start);
            if start >= self.broken.load(Ordering::Relaxed) {
                return Err(CtError::Http("status 500".into()));
            }
            if (start / 256).is_multiple_of(3) {
                std::thread::sleep(Duration::from_millis(30));
            }
            self.log.get_entries(start, end)
        }
        fn get_proof_by_hash(
            &self,
            leaf: &[u8; 32],
            n: u64,
        ) -> Result<(u64, Vec<[u8; 32]>), CtError> {
            self.log.get_proof_by_hash(leaf, n)
        }
        fn get_sth_consistency(&self, a: u64, b: u64) -> Result<Vec<[u8; 32]>, CtError> {
            self.log.get_sth_consistency(a, b)
        }
    }

    #[test]
    fn a_classic_log_is_read_in_parallel_and_taken_in_order() {
        const TILES: u64 = 20;
        const BAD: u64 = 13;
        // One watched certificate in every tile.
        let own: Vec<(usize, String)> = (0..20)
            .map(|t| (t * 256 + t, format!("t{t}.acmecorp.com")))
            .collect();
        let extra: Vec<(usize, &str)> = own.iter().map(|(i, n)| (*i, n.as_str())).collect();
        let mut log = cybermesh_ct::mock::MockRfc6962Log::build(
            "mock.example/classic",
            &entries(20, 0, &extra),
        )
        .unwrap();
        log.max_entries_per_call = 256;
        let info = log.log_info("classic", "http://127.0.0.1/");
        let broken = Arc::new(std::sync::atomic::AtomicU64::new(BAD * 256));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let api = Uneven {
            log,
            broken: broken.clone(),
            asked: asked.clone(),
        };
        let src = cybermesh_ct::rfc6962::Rfc6962Source::new(Box::new(api), &info).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::open(dir.path(), acme(), true).unwrap().quiet();
        let mut f = Follower::new(info, &src, &ctx, dir.path(), 100, 64).unwrap();
        let stop = AtomicBool::new(false);
        let found = || -> Vec<u64> {
            let a = alerts(dir.path());
            a.iter().map(|a| a.index / 256).collect()
        };

        // It stops at the tile it cannot read, and takes none of those read after it.
        let o = f.poll_once(&stop).unwrap();
        assert_eq!((o.tiles, o.caught_up, o.refused), (BAD, false, true));
        assert_eq!(f.next_tile(), Some(BAD));
        assert_eq!(found(), (0..BAD).collect::<Vec<_>>());
        let e = events(dir.path());
        assert_eq!(e.len(), 1, "{e:?}");
        assert_eq!(e[0].kind, "fetch_error");
        let most = asked.lock().unwrap().iter().max().copied().unwrap() / 256;
        assert!(most > BAD && most <= BAD + PARALLEL_TILES as u64, "{most}");

        broken.store(u64::MAX, Ordering::Relaxed);
        asked.lock().unwrap().clear();
        let o = f.poll_once(&stop).unwrap();
        assert_eq!(
            (o.tiles, o.caught_up, o.refused),
            (TILES - BAD, true, false)
        );
        assert_eq!(found(), (0..TILES).collect::<Vec<_>>());
        // No tile was downloaded twice, once to scan and once to prove.
        let mut a = asked.lock().unwrap().clone();
        a.sort_unstable();
        assert_eq!(a, (BAD..TILES).map(|t| t * 256).collect::<Vec<_>>());

        // A stop ends it before the next tile.
        stop.store(true, Ordering::Relaxed);
        assert_eq!(f.poll_once(&stop).unwrap().tiles, 0);
    }

    #[test]
    fn a_copy_of_an_entry_at_the_start_of_a_tile_does_not_stop_the_scan() {
        let all = entries(3, 0, &[(600, "late.acmecorp.com")]);
        let mut log =
            cybermesh_ct::mock::MockRfc6962Log::build("mock.example/classic", &all[..256]).unwrap();
        log.append_copy(255);
        log.extend(&all[257..]).unwrap();
        let info = log.log_info("classic", "http://127.0.0.1/");
        let src = cybermesh_ct::rfc6962::Rfc6962Source::new(Box::new(log), &info).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ctx = Ctx::open(dir.path(), acme(), true).unwrap().quiet();
        let mut f = Follower::new(info, &src, &ctx, dir.path(), 100, 64).unwrap();
        let o = f.poll_once(&AtomicBool::new(false)).unwrap();
        assert_eq!((o.tiles, o.caught_up, o.refused), (3, true, false));
        assert_eq!(alerts(dir.path()).len(), 1);
    }

    #[test]
    fn log_selection_refuses_duplicates_and_unknown_ids() {
        // 2027-01-01.
        const NOW: u64 = 1_798_761_600_000;
        let all = select_logs(None, &[], NOW).unwrap();
        let ids: BTreeSet<&str> = all.iter().map(|l| l.log_id.as_str()).collect();
        let expected: BTreeSet<String> = [
            "letsencrypt-willow",
            "letsencrypt-sycamore",
            "geomys-tuscolo",
            "geomys-trastevere",
        ]
        .iter()
        .flat_map(|log| ["2027h1", "2027h2", "2028h1", "2028h2"].map(|h| format!("{log}-{h}")))
        .collect();
        assert_eq!(ids, expected.iter().map(String::as_str).collect());
        for l in &all {
            l.validate().unwrap();
        }
        let id = all[0].log_id.clone();
        let one = select_logs(None, &[id.clone(), id.clone()], NOW).unwrap();
        assert_eq!(one.len(), 1);
        assert!(select_logs(None, &s(&["no-such-log"]), NOW).is_err());
        // Not followed by default, but known to those who name them.
        for id in ["google-parcelyard-2027h1", "digicert-sphinx2027h1"] {
            assert_eq!(select_logs(None, &s(&[id]), NOW).unwrap()[0].log_id, id);
        }

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("logs.json");
        fs::write(&p, serde_json::to_vec(&[&all[0], &all[0]]).unwrap()).unwrap();
        let e = select_logs(Some(&p), &[], NOW).unwrap_err();
        assert!(e.to_string().contains("appears twice"), "{e}");
        // A list the user gives is followed whole.
        let parcelyard = select_logs(None, &s(&["google-parcelyard-2027h1"]), NOW).unwrap();
        fs::write(&p, serde_json::to_vec(&parcelyard).unwrap()).unwrap();
        assert_eq!(select_logs(Some(&p), &[], NOW).unwrap(), parcelyard);
    }

    #[test]
    fn dates_are_formatted_in_utc() {
        assert_eq!(fmt_utc(0), "1970-01-01 00:00:00Z");
        assert_eq!(fmt_utc(951_782_400_000), "2000-02-29 00:00:00Z");
        assert_eq!(fmt_utc(1_796_000_000_123), "2026-11-30 00:53:20Z");
        // No overflow for any input.
        assert!(fmt_utc(u64::MAX).ends_with('Z'));
        assert_eq!(issuer_short("C=US, O=Let's Encrypt, CN=R11"), "R11");
        assert_eq!(issuer_short("O=Example"), "O=Example");
    }
}
