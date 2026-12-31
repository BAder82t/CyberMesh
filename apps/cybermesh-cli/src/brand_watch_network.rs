//! `cybermesh brand-watch --records ...`: brand alerts from the network's verified CT records
//! (`docs/design-verified-brand-alerts.md`, sections 3.2 and 3.3).
//!
//! Instead of scanning every tile of the logs, the node reads the signed verification records
//! that its own verifier keeps (`records/` and `received-records/`). A certificate is alerted
//! when two things hold:
//! 1. At least `--min-confirming` distinct verifier operators signed a `verified` record of a
//!    task whose `tiles_rescanned` holds the certificate's tile and whose matches name the
//!    certificate's entry with a name the pinned engine attributes to the brand. A verifier
//!    only lists a tile there after scanning it itself, so the match is its own finding.
//! 2. This node downloads that one tile, proves it against a checkpoint signed with the log's
//!    pinned key (consistent with the last one it accepted), and the pinned engine flags a
//!    name on the certificate for the brand.
//!
//! Point 2 alone decides what an alert says: no record can make the node report a certificate
//! the log does not hold, or one the engine does not flag. Point 1 decides which tiles it
//! downloads and who else has checked them.
//!
//! Records count only if they are at most 30 days old (as verifier nodes keep them), not
//! dated in the future, for at most 16 tiles, and for the engine and evidence this node pins
//! (as a verifier accepts a task). The brand is the pinned brand table's entry whose
//! legitimate domains include every `--domain`, so a subscriber cannot watch a brand that the
//! network does not scan for.
//!
//! Besides alerts, `events.jsonl` (also printed) gets:
//! - `not_confirmed`: a match for the brand in a verified record that fewer than
//!   `--min-confirming` operators had confirmed `--confirm-wait-secs` after its first record
//!   was signed, including a match no verifier re-scanned. It stays pending and is still
//!   alerted if more confirmations arrive.
//! - `match_not_in_log`: records confirmed a match, but no name the engine flags for the brand
//!   is on the certificate at that entry of the proven tile.
//! - `truncated_tile`: a verified record capped the matches of a tile, so a match for the
//!   brand may be missing from it. The node scans that tile itself; alerts from it have an
//!   empty `confirmed_by`.
//! - `gap`: tiles of a log with no verified record between verified ones, still open after
//!   `--confirm-wait-secs`.
//! - `lag`: at most hourly per log, the tiles between the newest verified tile and the log's
//!   latest signed checkpoint; `not_covered`: a pinned log with no verified record at all.
//! - `record_refused`, `evidence_differs`, `log_not_pinned`: records that do not count.
//! - checkpoint and tile refusals, as in standalone mode, once per log or tile and kind. A
//!   refused tile or checkpoint is tried again after 1 minute, then after twice as long each
//!   time, up to an hour.
//!
//! `state/network.json` keeps the accepted checkpoints and which matches, capped tiles and
//! gaps are settled. Records are re-read after a restart and an alert is on disk before its
//! match is marked settled, so a restart does not lose an alert and does not repeat one (a
//! crash while an alert is being written can repeat it, as in standalone mode).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, bail};
use cybermesh_analysis::{Brand, CtLogInfo, Engine, EvidenceBundle, engine_spec, normalize_domain};
use cybermesh_crypto::Digest;
use cybermesh_ct::{Entry, LogAuthenticator, TileSource};
use cybermesh_protocol::ct::MAX_TILES_PER_TASK;
use cybermesh_protocol::{EvidencePins, Role, TrustManifest};
use cybermesh_verifier::{TaskStatus, VerificationRecord, verify_record_envelope};
use serde::{Deserialize, Serialize};

use crate::brand_watch::{
    Alert, BrandWatchArgs, Confirmation, Ctx, Signal, Watched, Webhook, classify_by, deliver,
};
use crate::ct_gaps::coverage_gaps;
use crate::ct_watch::{
    Head, Jsonl, Refusal, check_extends, fetch_checkpoint, proven_entries, stop_on_signal,
};
use crate::util::{self, read_json, write_json};

/// Default `--min-confirming`: the subscriber's own verifier and one other organisation.
pub const DEFAULT_MIN_CONFIRMING: usize = 2;

/// Default `--confirm-wait-secs`. Verifiers settle a task within minutes, so an hour tells a
/// verifier that does not confirm the brand apart from a slow one.
pub const DEFAULT_CONFIRM_WAIT_SECS: u64 = 3600;

/// A `lag` event per log at most this often (seconds).
const LAG_EVERY_SECS: u64 = 3600;

/// Records older than this do not count (seconds): verifier nodes refuse and prune received
/// records of this age, so counting a node's own older records would make old matches and
/// gaps come back.
const MAX_RECORD_AGE_SECS: u64 = cybermesh_node::records::MAX_RECORD_AGE_SECS;

/// Records dated further in the future than this do not count yet (seconds).
const MAX_SKEW_SECS: u64 = 300;

/// Settled matches, tiles and gaps are remembered this long (seconds), longer than any record
/// that counts.
const FORGET_AFTER_SECS: u64 = MAX_RECORD_AGE_SECS + 86_400;

/// A refused tile or checkpoint is tried again after this long, doubling up to the maximum.
const RETRY_MIN_SECS: u64 = 60;
const RETRY_MAX_SECS: u64 = 3600;

/// Largest record file read, as `cybermesh release build`.
const MAX_RECORD_BYTES: usize = 16 << 20;

/// Entries per data tile.
const WIDTH: u64 = cybermesh_ct::tile::WIDTH as u64;

/// The pinned logs, by id, with a source for each.
pub type Logs = BTreeMap<String, (CtLogInfo, Box<dyn TileSource>)>;

/// The entry of the pinned brand table whose legitimate domains include every `domains`.
pub fn pinned_brand(evidence: &EvidenceBundle, domains: &[String]) -> Result<Brand> {
    let want = domains
        .iter()
        .map(|d| normalize_domain(d).map_err(|e| anyhow::anyhow!("--domain {d}: {e}")))
        .collect::<Result<BTreeSet<String>>>()?;
    let hits: Vec<&Brand> = evidence
        .brands
        .iter()
        .filter(|b| {
            let legit: BTreeSet<String> = b
                .legitimate
                .iter()
                .filter_map(|l| normalize_domain(l).ok())
                .collect();
            want.is_subset(&legit)
        })
        .collect();
    let list = want.iter().cloned().collect::<Vec<_>>().join(", ");
    match hits.as_slice() {
        [b] => Ok((*b).clone()),
        [] => bail!(
            "no brand in the pinned brand table has {list} among its legitimate domains: network \
             mode only alerts for brands the network scans for (docs/pilot.md says how to add \
             one); standalone brand-watch, without --records, watches any domain"
        ),
        many => bail!(
            "several brands of the pinned table have {list} among their legitimate domains ({}): \
             give a domain only one of them has",
            many.iter()
                .map(|b| b.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// The pinned engine's signal for `name` if it attributes the name to `brand`.
fn pinned_signal(engine: &Engine, brand: &str, name: &str) -> Signal {
    if !engine
        .brands_signalled(name)
        .ok()?
        .iter()
        .any(|b| b == brand)
    {
        return None;
    }
    let a = engine.assess(name).ok()?;
    Some((a.risk_score_bp, a.findings.iter().map(|f| f.code).collect()))
}

/// What the node keeps of one authenticated CT record.
#[derive(Debug, Clone)]
struct Summary {
    by: Confirmation,
    operator: String,
    log_id: String,
    first_tile: u64,
    tile_count: u32,
    verified: bool,
    /// Set when the record's engine or evidence is not the one this node pins: the record
    /// does not count.
    differs: Option<String>,
    /// Entry indexes whose match the pinned engine attributes to the brand. Empty unless the
    /// record is `verified`.
    shown: BTreeSet<u64>,
    /// The entries of `shown` in tiles the verifier re-scanned itself.
    confirms: BTreeSet<u64>,
    /// Tiles whose matches the record capped. Empty unless the record is `verified`.
    truncated: BTreeSet<u64>,
}

/// Summarises a CT record (`Ok(None)` for another task kind); an error refuses it.
fn summarise(
    d: &Digest,
    r: &VerificationRecord,
    engine: &Engine,
    brand: &str,
) -> Result<Option<Summary>, String> {
    let Some(ct) = r.ct.as_ref() else {
        return Ok(None);
    };
    if ct.tile_count == 0 || ct.tile_count > MAX_TILES_PER_TASK {
        return Err(format!(
            "a task of {} tiles (at most {MAX_TILES_PER_TASK})",
            ct.tile_count
        ));
    }
    let spec = engine_spec();
    let differs = if r.engine != spec {
        Some(format!("engine {} (this node: {spec})", r.engine))
    } else if r.evidence != engine.evidence().pins {
        Some(format!(
            "evidence pins {} (this node: {})",
            pins_digest(&r.evidence),
            pins_digest(&engine.evidence().pins)
        ))
    } else {
        None
    };
    let verified = r.status == TaskStatus::Verified && differs.is_none();
    let end = ct.first_tile.saturating_add(u64::from(ct.tile_count));
    let in_task = |t: &u64| (ct.first_tile..end).contains(t);
    let rescanned: BTreeSet<u64> = ct.tiles_rescanned.iter().copied().filter(in_task).collect();
    let mut shown = BTreeSet::new();
    let mut confirms = BTreeSet::new();
    let mut truncated = BTreeSet::new();
    if verified {
        for m in &ct.matches {
            let tile = m.index / WIDTH;
            if !in_task(&tile)
                || !engine
                    .brands_signalled(&m.name)
                    .is_ok_and(|bs| bs.iter().any(|b| b == brand))
            {
                continue;
            }
            shown.insert(m.index);
            if rescanned.contains(&tile) {
                confirms.insert(m.index);
            }
        }
        truncated = ct.truncated_tiles.iter().copied().filter(in_task).collect();
    }
    Ok(Some(Summary {
        by: Confirmation {
            operator: r.verifier.operator.to_string(),
            verifier: r.verifier.key.to_string(),
            task_id: r.task_id.clone(),
            record: d.to_string(),
            verified_at: r.verified_at,
        },
        operator: r.verifier.operator.to_string(),
        log_id: ct.log_id.clone(),
        first_tile: ct.first_tile,
        tile_count: ct.tile_count,
        verified,
        differs,
        shown,
        confirms,
        truncated,
    }))
}

/// A short digest of evidence pins, for messages.
fn pins_digest(p: &EvidencePins) -> String {
    let parts: Vec<String> = p.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let d = Digest::of(parts.join("\n").as_bytes()).to_string();
    d.chars().take(19).collect()
}

/// A record file as last read.
#[derive(Debug)]
struct FileSeen {
    len: u64,
    modified: Option<SystemTime>,
    /// `None` for a refused file, a record of another task kind, or one too old to count.
    summary: Option<Summary>,
}

/// The records in the `--records` directories. A file is read again only when its size or
/// modification time changes.
#[derive(Debug)]
struct RecordIndex {
    dirs: Vec<PathBuf>,
    files: HashMap<PathBuf, FileSeen>,
}

impl RecordIndex {
    /// Reads new and changed files and forgets removed ones and records older than `oldest`.
    /// Returns the files refused.
    fn refresh(
        &mut self,
        m: &TrustManifest,
        engine: &Engine,
        brand: &str,
        oldest: u64,
    ) -> Result<Vec<(PathBuf, String)>> {
        let mut present = HashSet::new();
        let mut refused = Vec::new();
        for dir in &self.dirs {
            let rd = fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?;
            for e in rd.filter_map(Result::ok) {
                let p = e.path();
                // `DirEntry::metadata` does not follow links: only regular files are read.
                let Ok(meta) = e.metadata() else { continue };
                if !meta.is_file() || p.extension().is_none_or(|x| x != "json") {
                    continue;
                }
                present.insert(p.clone());
                let (len, modified) = (meta.len(), meta.modified().ok());
                if self
                    .files
                    .get(&p)
                    .is_some_and(|f| f.len == len && f.modified == modified)
                {
                    continue;
                }
                let summary = match read_record(&p, len, m)
                    .and_then(|(d, r)| summarise(&d, &r, engine, brand))
                {
                    Ok(s) => s,
                    Err(e) => {
                        refused.push((p.clone(), e));
                        None
                    }
                };
                self.files.insert(
                    p,
                    FileSeen {
                        len,
                        modified,
                        summary,
                    },
                );
            }
        }
        self.files.retain(|p, _| present.contains(p));
        for f in self.files.values_mut() {
            if f.summary
                .as_ref()
                .is_some_and(|s| s.by.verified_at < oldest)
            {
                f.summary = None;
            }
        }
        Ok(refused)
    }

    fn summaries(&self) -> impl Iterator<Item = &Summary> {
        self.files.values().filter_map(|f| f.summary.as_ref())
    }
}

fn read_record(
    p: &Path,
    len: u64,
    m: &TrustManifest,
) -> Result<(Digest, VerificationRecord), String> {
    if usize::try_from(len).map_or(true, |l| l > MAX_RECORD_BYTES) {
        return Err(format!("larger than {MAX_RECORD_BYTES} bytes"));
    }
    let bytes = fs::read(p).map_err(|e| e.to_string())?;
    verify_record_envelope(&bytes, m, MAX_RECORD_BYTES)
        .map_err(|e| format!("not a valid verification record: {e}"))
}

/// When something was settled, per log and key (seconds since the epoch).
type Marks = BTreeMap<String, BTreeMap<u64, u64>>;

fn marked(m: &Marks, log: &str, k: u64) -> bool {
    m.get(log).is_some_and(|x| x.contains_key(&k))
}

fn mark(m: &mut Marks, log: &str, k: u64, at: u64) {
    m.entry(log.to_owned()).or_default().insert(k, at);
}

fn forget_before(m: &mut Marks, cutoff: u64) {
    for x in m.values_mut() {
        x.retain(|_, at| *at >= cutoff);
    }
    m.retain(|_, x| !x.is_empty());
}

/// A gap that has been reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GapSeen {
    log_id: String,
    first_tile: u64,
    tile_count: u64,
    at: u64,
}

/// `state/network.json`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetState {
    /// The brand this directory watches; another brand is refused.
    brand: String,
    /// The last accepted checkpoint of each log.
    heads: BTreeMap<String, Head>,
    /// Matches alerted or found not to be in the log, by entry index.
    settled: Marks,
    /// Matches whose `not_confirmed` event was written, by entry index.
    not_confirmed: Marks,
    /// Capped tiles this node scanned itself, by tile.
    truncated: Marks,
    gaps: Vec<GapSeen>,
}

/// Settings of network mode.
#[derive(Debug, Clone)]
pub struct NetConfig {
    pub records: Vec<PathBuf>,
    pub min_confirming: usize,
    pub confirm_wait_secs: u64,
    /// Data tiles downloaded per poll at most.
    pub max_tiles_per_poll: u64,
}

/// What one poll did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NetPoll {
    /// New alerts.
    pub alerts: usize,
    /// Matches waiting for confirmations or for their tile, and capped tiles not yet scanned.
    pub pending: usize,
}

/// A brand match in verified records that is not settled.
#[derive(Debug, Default)]
struct Candidate {
    /// When the earliest record showing it was signed.
    first_at: u64,
    /// The earliest confirmation of each operator.
    ops: BTreeMap<String, Confirmation>,
}

/// Matches with enough confirmations, by (log, tile): entry index and confirmations.
type Confirmed = BTreeMap<(String, u64), Vec<(u64, Vec<Confirmation>)>>;

/// The checkpoint accepted for each log in this poll, `None` if it was refused or not tried.
type Auths<'a> = HashMap<String, Option<Box<dyn LogAuthenticator + 'a>>>;

/// A refused checkpoint (`None`) or tile of a log, and when to try it again.
type RetryKey = (String, Option<u64>);

#[derive(Debug, Clone)]
struct Retry {
    kind: &'static str,
    next_at: u64,
    delay: u64,
}

/// Network mode for one brand.
pub struct NetWatch<'a> {
    ctx: &'a Ctx,
    engine: Engine,
    brand: String,
    manifest: TrustManifest,
    logs: &'a Logs,
    records: RecordIndex,
    cfg: NetConfig,
    state_path: PathBuf,
    state: NetState,
    /// When each open gap was first seen (in memory: after a restart the wait starts again).
    gap_seen: HashMap<(String, u64, u64), u64>,
    lag_reported: HashMap<String, u64>,
    retry: HashMap<RetryKey, Retry>,
    /// Events written once per run: unpinned logs, uncovered logs, differing evidence.
    noted: HashSet<String>,
    /// `stats.jsonl`, and the counts it reports for this run.
    stats: Jsonl,
    tiles_downloaded: u64,
    alerts_total: u64,
}

/// `stats.jsonl`: one line per poll, to measure what network mode costs a subscriber. The
/// counts are for this run of the process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatsLine {
    pub t_ms: u64,
    /// Bytes (decompressed) and requests this process fetched from CT logs: checkpoints,
    /// hash tiles and data tiles.
    pub ct_http_bytes: u64,
    pub ct_http_requests: u64,
    /// Data tiles fetched so far, to prove a match or scan a capped tile (a fetch that fails
    /// or is refused counts too).
    pub tiles_downloaded: u64,
    /// Alerts so far.
    pub alerts: u64,
    /// Matches and capped tiles still waiting after this poll.
    pub pending: u64,
    /// Record files that count (authenticated CT records, recent enough).
    pub records: u64,
}

impl<'a> NetWatch<'a> {
    pub fn new(
        ctx: &'a Ctx,
        dir: &Path,
        evidence: EvidenceBundle,
        manifest: TrustManifest,
        logs: &'a Logs,
        cfg: NetConfig,
    ) -> Result<Self> {
        if cfg.min_confirming == 0 {
            bail!("--min-confirming must be at least 1");
        }
        let brand = ctx.watched.brand.name.clone();
        if !evidence.brands.iter().any(|b| b.name == brand) {
            bail!("brand {brand} is not in the pinned brand table");
        }
        let state_path = dir.join("state").join("network.json");
        let state = if state_path.exists() {
            let s: NetState = read_json(&state_path)?;
            if s.brand != brand {
                bail!(
                    "{} belongs to brand {}, not {brand}: use another --out",
                    state_path.display(),
                    s.brand
                );
            }
            s
        } else {
            NetState {
                brand: brand.clone(),
                ..NetState::default()
            }
        };
        Ok(Self {
            ctx,
            engine: Engine::new(evidence),
            brand,
            manifest,
            logs,
            records: RecordIndex {
                dirs: cfg.records.clone(),
                files: HashMap::new(),
            },
            cfg,
            state_path,
            state,
            gap_seen: HashMap::new(),
            lag_reported: HashMap::new(),
            retry: HashMap::new(),
            noted: HashSet::new(),
            stats: Jsonl::open(&dir.join("stats.jsonl"))?,
            tiles_downloaded: 0,
            alerts_total: 0,
        })
    }

    /// Writes an event once per run for `key`.
    fn note(&mut self, key: String, log: &str, kind: &str, detail: String) -> Result<()> {
        if self.noted.insert(key) {
            self.ctx.event(log, kind, detail)?;
        }
        Ok(())
    }

    fn may_try(&self, k: &RetryKey, now: u64) -> bool {
        self.retry.get(k).is_none_or(|r| now >= r.next_at)
    }

    /// Records a refusal: an event the first time it is refused this way, then a wait
    /// before the next try that doubles each time.
    fn refused(&mut self, k: RetryKey, r: Refusal, now: u64) -> Result<()> {
        let prev = self.retry.get(&k);
        if prev.is_none_or(|p| p.kind != r.kind) {
            self.ctx.event(&k.0, r.kind, r.detail)?;
        }
        let delay = prev.map_or(RETRY_MIN_SECS, |p| {
            p.delay.saturating_mul(2).min(RETRY_MAX_SECS)
        });
        self.retry.insert(
            k,
            Retry {
                kind: r.kind,
                next_at: now.saturating_add(delay),
                delay,
            },
        );
        Ok(())
    }

    /// The log's checkpoint for this poll: fetched once, checked to extend the last accepted
    /// one, and accepted. Refusals are events and give `None`.
    fn authenticated<'b>(
        &mut self,
        auths: &'b mut Auths<'a>,
        log: &str,
        now: u64,
    ) -> Result<Option<&'b dyn LogAuthenticator>> {
        if !auths.contains_key(log) {
            let a = self.authenticate(log, now)?;
            auths.insert(log.to_owned(), a);
        }
        Ok(auths
            .get(log)
            .and_then(|a| a.as_deref())
            .map(|a| a as &dyn LogAuthenticator))
    }

    fn authenticate(
        &mut self,
        log: &str,
        now: u64,
    ) -> Result<Option<Box<dyn LogAuthenticator + 'a>>> {
        let logs: &'a Logs = self.logs;
        let Some((info, src)) = logs.get(log) else {
            return Ok(None);
        };
        let k = (log.to_owned(), None);
        if !self.may_try(&k, now) {
            return Ok(None);
        }
        let cp = match fetch_checkpoint(&**src, info) {
            Ok(cp) => cp,
            Err(r) => {
                self.refused(k, r, now)?;
                return Ok(None);
            }
        };
        let auth = cybermesh_ct::authenticator(&**src, cp.clone());
        if let Some(h) = self.state.heads.get(log)
            && let Err(r) = check_extends(&*auth, &h.checkpoint()?)
        {
            self.refused(k, r, now)?;
            return Ok(None);
        }
        self.retry.remove(&k);
        self.state.heads.insert(log.to_owned(), Head::of(&cp));
        Ok(Some(auth))
    }

    /// The entries of one tile, proven against an accepted checkpoint, if the poll's budget
    /// allows another download. Refusals are events and give `None`.
    fn proven_tile(
        &mut self,
        auths: &mut Auths<'a>,
        budget: &mut u64,
        log: &str,
        tile: u64,
        now: u64,
    ) -> Result<Option<Vec<Entry>>> {
        let k = (log.to_owned(), Some(tile));
        if *budget == 0 || !self.may_try(&k, now) {
            return Ok(None);
        }
        let Some(auth) = self.authenticated(auths, log, now)? else {
            return Ok(None);
        };
        let full = auth.checkpoint().full_tiles();
        let got = if tile >= full {
            Err(Refusal {
                kind: "tile_not_yet_in_checkpoint",
                detail: format!("data tile {tile}: the log's checkpoint has {full} full tiles"),
            })
        } else {
            *budget -= 1;
            proven_entries(auth, tile)
        };
        match got {
            Ok(e) => {
                self.retry.remove(&k);
                Ok(Some(e))
            }
            Err(r) => {
                self.refused(k, r, now)?;
                Ok(None)
            }
        }
    }

    /// The certificate at `e` as an alert for the brand, if the pinned engine flags a name on
    /// it for the brand.
    fn classify(&self, log: &str, e: &Entry) -> Option<Alert> {
        classify_by(&self.ctx.watched, false, log, e, |n| {
            pinned_signal(&self.engine, &self.brand, n)
        })
        .ok()
        .flatten()
    }

    /// One poll: read new records, alert confirmed matches, scan capped tiles, and report
    /// matches still unconfirmed, gaps and lag. Errors are local (disk) failures.
    pub fn poll_once(&mut self, now: u64, stop: &AtomicBool) -> Result<NetPoll> {
        let refused = self.records.refresh(
            &self.manifest,
            &self.engine,
            &self.brand,
            now.saturating_sub(MAX_RECORD_AGE_SECS),
        )?;
        for (p, e) in refused {
            self.ctx
                .event("records", "record_refused", format!("{}: {e}", p.display()))?;
        }

        let mut cands: BTreeMap<(String, u64), Candidate> = BTreeMap::new();
        let mut capped: BTreeMap<(String, u64), Confirmation> = BTreeMap::new();
        let mut newest: BTreeMap<String, u64> = BTreeMap::new();
        let mut notes = Vec::new();
        let gaps = {
            let mut tasks = Vec::new();
            for s in self.records.summaries() {
                if s.by.verified_at > now.saturating_add(MAX_SKEW_SECS) {
                    continue;
                }
                if !self.logs.contains_key(&s.log_id) {
                    notes.push((
                        format!("log_not_pinned {}", s.log_id),
                        s.log_id.clone(),
                        "log_not_pinned",
                        "records name this log, but the evidence does not pin it".to_owned(),
                    ));
                    continue;
                }
                if let Some(d) = &s.differs {
                    notes.push((
                        format!("evidence_differs {d}"),
                        "records".to_owned(),
                        "evidence_differs",
                        format!(
                            "records with {d} do not count, for example {} of {}",
                            s.by.record, s.operator
                        ),
                    ));
                    continue;
                }
                tasks.push((s.log_id.as_str(), s.first_tile, s.tile_count, s.verified));
                if !s.verified {
                    continue;
                }
                let end = s.first_tile.saturating_add(u64::from(s.tile_count));
                let n = newest.entry(s.log_id.clone()).or_insert(end);
                *n = (*n).max(end);
                for &i in &s.shown {
                    if marked(&self.state.settled, &s.log_id, i) {
                        continue;
                    }
                    let c = cands
                        .entry((s.log_id.clone(), i))
                        .or_insert_with(|| Candidate {
                            first_at: s.by.verified_at,
                            ops: BTreeMap::new(),
                        });
                    c.first_at = c.first_at.min(s.by.verified_at);
                    if s.confirms.contains(&i)
                        && c.ops
                            .get(&s.operator)
                            .is_none_or(|x| s.by.verified_at < x.verified_at)
                    {
                        c.ops.insert(s.operator.clone(), s.by.clone());
                    }
                }
                for &t in &s.truncated {
                    if !marked(&self.state.truncated, &s.log_id, t) {
                        capped
                            .entry((s.log_id.clone(), t))
                            .or_insert_with(|| s.by.clone());
                    }
                }
            }
            coverage_gaps(&tasks)
        };
        for (key, log, kind, detail) in notes {
            self.note(key, &log, kind, detail)?;
        }

        let mut out = NetPoll::default();
        let mut auths: Auths<'a> = HashMap::new();
        let mut budget = self.cfg.max_tiles_per_poll;
        let mut by_tile: Confirmed = BTreeMap::new();
        for ((log, i), c) in cands {
            if c.ops.len() >= self.cfg.min_confirming {
                by_tile
                    .entry((log, i / WIDTH))
                    .or_default()
                    .push((i, c.ops.into_values().collect()));
                continue;
            }
            out.pending += 1;
            if now >= c.first_at.saturating_add(self.cfg.confirm_wait_secs)
                && !marked(&self.state.not_confirmed, &log, i)
            {
                self.ctx.event(
                    &log,
                    "not_confirmed",
                    format!(
                        "entry {i}: {} of {} verifier operators confirmed it ({}); it is alerted \
                         if more confirm it",
                        c.ops.len(),
                        self.cfg.min_confirming,
                        describe(c.ops.values())
                    ),
                )?;
                mark(&mut self.state.not_confirmed, &log, i, now);
            }
        }

        for ((log, tile), items) in by_tile {
            let entries = if stop.load(Ordering::Relaxed) {
                None
            } else {
                self.proven_tile(&mut auths, &mut budget, &log, tile, now)?
            };
            let Some(entries) = entries else {
                out.pending += items.len();
                continue;
            };
            for (i, confs) in items {
                match entries
                    .iter()
                    .find(|e| e.index == i)
                    .and_then(|e| self.classify(&log, e))
                {
                    Some(mut a) => {
                        a.text = format!("{}, confirmed by {}", a.text, describe(confs.iter()));
                        a.confirmed_by = Some(confs);
                        if self.ctx.report(&a)? {
                            out.alerts += 1;
                        }
                    }
                    None => self.ctx.event(
                        &log,
                        "match_not_in_log",
                        format!(
                            "entry {i}: records of {} show a match for {}, but no name on the \
                             certificate in the proven tile is flagged for it",
                            describe(confs.iter()),
                            self.brand
                        ),
                    )?,
                }
                mark(&mut self.state.settled, &log, i, now);
            }
        }

        for ((log, tile), by) in capped {
            let entries = if stop.load(Ordering::Relaxed) {
                None
            } else {
                self.proven_tile(&mut auths, &mut budget, &log, tile, now)?
            };
            let Some(entries) = entries else {
                out.pending += 1;
                continue;
            };
            let mut new = 0usize;
            for e in &entries {
                if let Some(mut a) = self.classify(&log, e) {
                    a.text = format!("{}, found by this node's scan of a capped tile", a.text);
                    a.confirmed_by = Some(Vec::new());
                    if self.ctx.report(&a)? {
                        new += 1;
                    }
                }
            }
            self.ctx.event(
                &log,
                "truncated_tile",
                format!(
                    "data tile {tile}: matches capped in record {} of {}; scanned here: {new} new \
                     alert(s)",
                    by.record, by.operator
                ),
            )?;
            out.alerts += new;
            mark(&mut self.state.truncated, &log, tile, now);
        }

        let open: HashSet<(String, u64, u64)> = gaps
            .iter()
            .map(|g| (g.log_id.clone(), g.first_tile, g.tile_count))
            .collect();
        self.gap_seen.retain(|k, _| open.contains(k));
        for g in &gaps {
            let k = (g.log_id.clone(), g.first_tile, g.tile_count);
            let first = *self.gap_seen.entry(k).or_insert(now);
            let reported = self.state.gaps.iter().any(|x| {
                x.log_id == g.log_id && x.first_tile == g.first_tile && x.tile_count == g.tile_count
            });
            if now >= first.saturating_add(self.cfg.confirm_wait_secs) && !reported {
                self.ctx.event(
                    &g.log_id,
                    "gap",
                    format!(
                        "tiles {}..{} ({} tile(s)) have no verified record: a match in them \
                         cannot be alerted",
                        g.first_tile,
                        g.last_tile(),
                        g.tile_count
                    ),
                )?;
                self.state.gaps.push(GapSeen {
                    log_id: g.log_id.clone(),
                    first_tile: g.first_tile,
                    tile_count: g.tile_count,
                    at: now,
                });
            }
        }

        let logs: &'a Logs = self.logs;
        for log in logs.keys() {
            let Some(&end) = newest.get(log) else {
                self.note(
                    format!("not_covered {log}"),
                    log,
                    "not_covered",
                    "no verified record for this log: none of its certificates can be alerted"
                        .into(),
                )?;
                continue;
            };
            self.noted.remove(&format!("not_covered {log}"));
            if self
                .lag_reported
                .get(log)
                .is_some_and(|t| now < t.saturating_add(LAG_EVERY_SECS))
            {
                continue;
            }
            if let Some(a) = self.authenticated(&mut auths, log, now)? {
                let full = a.checkpoint().full_tiles();
                self.ctx.event(
                    log,
                    "lag",
                    format!(
                        "{} tile(s) between the newest verified tile ({}) and the log's latest \
                         signed checkpoint ({full} full tiles)",
                        full.saturating_sub(end),
                        end.saturating_sub(1)
                    ),
                )?;
                self.lag_reported.insert(log.clone(), now);
            }
        }

        let cutoff = now.saturating_sub(FORGET_AFTER_SECS);
        forget_before(&mut self.state.settled, cutoff);
        forget_before(&mut self.state.not_confirmed, cutoff);
        forget_before(&mut self.state.truncated, cutoff);
        self.state.gaps.retain(|g| g.at >= cutoff);
        write_json(&self.state_path, &self.state)?;
        self.tiles_downloaded += self.cfg.max_tiles_per_poll - budget;
        self.alerts_total += out.alerts as u64;
        let (ct_http_bytes, ct_http_requests) = cybermesh_ct::http::transfer_totals();
        // Stats are only for measuring: a failed write must not stop the alerts.
        if let Err(e) = self.stats.write(&StatsLine {
            t_ms: crate::ct_watch::now_ms(),
            ct_http_bytes,
            ct_http_requests,
            tiles_downloaded: self.tiles_downloaded,
            alerts: self.alerts_total,
            pending: out.pending as u64,
            records: self.records.summaries().count() as u64,
        }) {
            eprintln!("stats.jsonl not written: {e:#}");
        }
        Ok(out)
    }
}

/// `org-a, org-b`: the operators of some confirmations.
fn describe<'c>(cs: impl Iterator<Item = &'c Confirmation>) -> String {
    let ops: BTreeSet<&str> = cs.map(|c| c.operator.as_str()).collect();
    if ops.is_empty() {
        return "no verifier operator".into();
    }
    ops.into_iter().collect::<Vec<_>>().join(", ")
}

/// Operators with an enrolled verifier key.
fn verifier_operators(m: &TrustManifest) -> usize {
    m.members
        .iter()
        .filter(|x| x.roles.contains(&Role::Verifier))
        .map(|x| &x.operator)
        .collect::<BTreeSet<_>>()
        .len()
}

pub fn run(a: &BrandWatchArgs) -> Result<()> {
    let (Some(manifest), Some(root), Some(evidence)) = (&a.manifest, &a.root, &a.evidence) else {
        bail!("--records needs --manifest, --root and --evidence");
    };
    for d in &a.records {
        if !d.is_dir() {
            bail!("--records {}: not a directory", d.display());
        }
    }
    let m = util::load_manifest(manifest, root, util::now())?;
    let ev = EvidenceBundle::load(evidence)?;
    let brand = pinned_brand(&ev, &a.domains)?;
    let webhook = a.webhook.as_deref().map(Webhook::new).transpose()?;
    let logs: Logs = ev
        .ct_logs
        .iter()
        .map(|i| {
            let src = cybermesh_ct::http::open_log_as(
                i,
                Duration::from_secs(30),
                a.log_contact.as_ref(),
            )?;
            Ok((i.log_id.clone(), (i.clone(), src)))
        })
        .collect::<Result<_>>()?;
    let ctx = Ctx::open(&a.out, Watched::from_brand(&brand), false)?;
    let (ctx, outbox) = if webhook.is_some() {
        let (c, rx) = ctx.with_webhook_queue();
        (c, Some(rx))
    } else {
        (ctx, None)
    };
    eprintln!(
        "network mode: watching brand {} (legitimate domains: {}) through the verified records \
         in {}",
        brand.name,
        brand.legitimate.join(", "),
        a.records
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    eprintln!(
        "a certificate is alerted once {} verifier operator(s) re-scanned its tile and this node \
         proved it in the log; matches still short of that after {} s are written as events",
        a.min_confirming, a.confirm_wait_secs
    );
    if a.min_confirming < 2 {
        eprintln!(
            "warning: with --min-confirming {}, one verifier operator, which may be this node's \
             own, is enough: no other organisation needs to confirm an alert",
            a.min_confirming
        );
    }
    let ops = verifier_operators(&m);
    if ops < a.min_confirming {
        eprintln!(
            "warning: the manifest enrols verifiers of {ops} operator(s), fewer than \
             --min-confirming {}: nothing can be alerted until more are enrolled",
            a.min_confirming
        );
    }
    eprintln!(
        "alerts are printed here and written to {}; stop with Ctrl-C",
        a.out.join("alerts.jsonl").display()
    );
    let mut w = NetWatch::new(
        &ctx,
        &a.out,
        ev,
        m,
        &logs,
        NetConfig {
            records: a.records.clone(),
            min_confirming: a.min_confirming,
            confirm_wait_secs: a.confirm_wait_secs,
            max_tiles_per_poll: a.max_tiles_per_poll.max(1),
        },
    )?;
    let stop = Arc::new(AtomicBool::new(false));
    stop_on_signal(&stop);
    let poll = Duration::from_secs(a.poll_secs.max(1));
    let t0 = Instant::now();
    let over = || {
        a.duration_secs
            .is_some_and(|d| t0.elapsed() >= Duration::from_secs(d))
    };
    std::thread::scope(|scope| -> Result<()> {
        let delivery = match (&webhook, outbox) {
            (Some(hook), Some(rx)) => {
                let (ctx, stop) = (&ctx, &stop);
                Some(scope.spawn(move || deliver(hook, &rx, ctx, stop)))
            }
            _ => None,
        };
        let mut result = Ok(());
        while !stop.load(Ordering::Relaxed) && !over() {
            let t = Instant::now();
            match w.poll_once(util::now(), &stop) {
                // More to do than one poll's tile budget: poll again at once.
                Ok(o) if o.pending > 0 && o.alerts > 0 => continue,
                Ok(_) => {}
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
            while t.elapsed() < poll && !stop.load(Ordering::Relaxed) && !over() {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        stop.store(true, Ordering::Relaxed);
        if let Some(d) = delivery {
            match d.join() {
                Ok(r) => {
                    if result.is_ok() {
                        result = r.context("webhook delivery");
                    }
                }
                Err(_) => {
                    if result.is_ok() {
                        result = Err(anyhow::anyhow!("webhook delivery panicked"));
                    }
                }
            }
        }
        result
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::sync::RwLock;

    use clap::Parser;
    use cybermesh_crypto::{SecretKey, canonical};
    use cybermesh_ct::CtError;
    use cybermesh_ct::mock::{MockEntry, MockLog};
    use cybermesh_protocol::ct::CtMatch;
    use cybermesh_protocol::testkit::{TestNetwork, test_key};
    use cybermesh_protocol::{EngineSpec, Member, OperatorId, Verdict, payload_type};
    use cybermesh_verifier::VerifierId;
    use cybermesh_verifier::ct::CtScanDetail;

    use super::*;
    use crate::ct_watch::EventRecord;

    const LOG: &str = "mock-log";
    const WAIT: u64 = DEFAULT_CONFIRM_WAIT_SECS;

    /// A mock log that tests can grow between polls.
    struct Shared(Arc<RwLock<MockLog>>);

    impl TileSource for Shared {
        fn data_tile(&self, n: u64) -> Result<Vec<u8>, CtError> {
            self.0.read().unwrap().data_tile(n)
        }
        fn hash_tile(&self, level: u8, n: u64, width: Option<u8>) -> Result<Vec<u8>, CtError> {
            self.0.read().unwrap().hash_tile(level, n, width)
        }
        fn checkpoint(&self) -> Result<String, CtError> {
            self.0.read().unwrap().checkpoint()
        }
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

    fn brand(name: &str, legit: &str) -> Brand {
        Brand {
            name: name.into(),
            tokens: vec![name.into()],
            legitimate: vec![legit.into()],
        }
    }

    /// Who signs records: verifiers of `org-a` (the subscriber's own: keys 0 and 3), `org-b`
    /// (key 1) and `org-c` (key 2).
    struct Net {
        manifest: TrustManifest,
        network_id: String,
        keys: Vec<(SecretKey, VerifierId)>,
    }

    fn net() -> Net {
        let mut net = TestNetwork::new(&[("org-a", 1), ("org-b", 1), ("org-c", 1)], util::now());
        let org_a = OperatorId::new("org-a").unwrap();
        let mut keys = vec![(
            SecretKey::from_seed(&net.verifier.seed()),
            VerifierId {
                key: net.verifier.key_id(),
                operator: org_a.clone(),
            },
        )];
        for (k, op) in &net.other_verifiers {
            keys.push((
                SecretKey::from_seed(&k.seed()),
                VerifierId {
                    key: k.key_id(),
                    operator: op.clone(),
                },
            ));
        }
        // A second verifier of org-a.
        let second = test_key("org-a-verifier-2");
        net.manifest.members.push(Member {
            label: "org-a-verifier-2".into(),
            operator: org_a.clone(),
            public_key: second.public_key(),
            roles: vec![Role::Verifier],
        });
        keys.push((
            SecretKey::from_seed(&second.seed()),
            VerifierId {
                key: second.key_id(),
                operator: org_a,
            },
        ));
        Net {
            manifest: net.manifest.clone(),
            network_id: net.network_id.clone(),
            keys,
        }
    }

    /// What a record says about its task.
    #[derive(Clone)]
    struct Rec {
        task: &'static str,
        first_tile: u64,
        tile_count: u32,
        rescanned: Vec<u64>,
        matches: Vec<(u64, &'static str)>,
        truncated: Vec<u64>,
        status: TaskStatus,
        verified_at: u64,
        engine: EngineSpec,
    }

    fn rec(task: &'static str, rescanned: &[u64], matches: &[(u64, &'static str)]) -> Rec {
        Rec {
            task,
            first_tile: 0,
            tile_count: 2,
            rescanned: rescanned.to_vec(),
            matches: matches.to_vec(),
            truncated: Vec::new(),
            status: TaskStatus::Verified,
            verified_at: util::now(),
            engine: engine_spec(),
        }
    }

    /// Writes a record naming verifier `named`, signed by verifier `signer`, into `dir`.
    fn write_record(n: &Net, dir: &Path, named: usize, signer: usize, r: &Rec) {
        let ct = CtScanDetail {
            log_id: LOG.into(),
            first_tile: r.first_tile,
            tile_count: r.tile_count,
            tiles_checked_against_log: r.tile_count,
            tiles_rescanned: r.rescanned.clone(),
            entries: u64::from(r.tile_count) * 256,
            unparsed: 0,
            matches: r
                .matches
                .iter()
                .map(|(i, name)| CtMatch {
                    index: *i,
                    name: (*name).into(),
                    risk_score_bp: 5000,
                    verdict: Verdict::Suspicious,
                    codes: vec![],
                })
                .collect(),
            truncated_tiles: r.truncated.clone(),
            log_inconsistent_tiles: vec![],
        };
        let record = VerificationRecord {
            v: cybermesh_protocol::PROTOCOL_VERSION,
            network_id: n.network_id.clone(),
            verifier: n.keys[named].1.clone(),
            task_id: r.task.into(),
            attempt: 0,
            task_digest: Digest::of(r.task.as_bytes()),
            input_digest: Digest::of(b"input"),
            engine: r.engine.clone(),
            // The fixture's evidence pins nothing.
            evidence: BTreeMap::new(),
            status: r.status,
            recomputed: false,
            accepted_assessments_digest: None,
            accepted: vec![],
            rejected: vec![],
            rejected_overflow: 0,
            faults: vec![],
            outcomes: vec![],
            verified_at: r.verified_at,
            ct: Some(ct),
        };
        let env = cybermesh_crypto::Envelope::sign(
            payload_type::VERIFICATION,
            &canonical::to_vec(&record).unwrap(),
            &n.keys[signer].0,
        );
        let name = format!("{}-{}-{named}-{signer}.json", r.task, r.status as u8);
        fs::write(dir.join(name), env.to_vec().unwrap()).unwrap();
    }

    struct Fx {
        n: Net,
        log: Arc<RwLock<MockLog>>,
        logs: Logs,
        evidence: EvidenceBundle,
        records: tempfile::TempDir,
        out: tempfile::TempDir,
    }

    /// A log of 2 tiles with lookalikes of `acmecorp` at entries 10 and 300 and one of
    /// `examplebank` at 20, and a pinned table with both brands.
    fn fx() -> Fx {
        let log = MockLog::build(
            "mock.example/net",
            &entries(
                2,
                0,
                &[
                    (10, "acmecorp-login.com"),
                    (20, "examplebank-secure.net"),
                    (300, "acmecorp-verify.net"),
                ],
            ),
        )
        .unwrap();
        let info = log.log_info(LOG, "http://127.0.0.1:1/");
        let log = Arc::new(RwLock::new(log));
        let mut logs: Logs = BTreeMap::new();
        logs.insert(
            LOG.into(),
            (
                info.clone(),
                Box::new(Shared(log.clone())) as Box<dyn TileSource>,
            ),
        );
        Fx {
            n: net(),
            log,
            logs,
            evidence: EvidenceBundle {
                brands: vec![
                    brand("acmecorp", "acmecorp.com"),
                    brand("examplebank", "examplebank.com"),
                ],
                ct_logs: vec![info],
                ..EvidenceBundle::default()
            },
            records: tempfile::tempdir().unwrap(),
            out: tempfile::tempdir().unwrap(),
        }
    }

    fn ctx(f: &Fx) -> Ctx {
        Ctx::open(
            f.out.path(),
            Watched::from_brand(&f.evidence.brands[0]),
            false,
        )
        .unwrap()
        .quiet()
    }

    fn watch_with<'a>(f: &'a Fx, ctx: &'a Ctx, min: usize, max_tiles: u64) -> NetWatch<'a> {
        NetWatch::new(
            ctx,
            f.out.path(),
            f.evidence.clone(),
            f.n.manifest.clone(),
            &f.logs,
            NetConfig {
                records: vec![f.records.path().to_owned()],
                min_confirming: min,
                confirm_wait_secs: WAIT,
                max_tiles_per_poll: max_tiles,
            },
        )
        .unwrap()
    }

    fn watch<'a>(f: &'a Fx, ctx: &'a Ctx, min: usize) -> NetWatch<'a> {
        watch_with(f, ctx, min, 64)
    }

    fn poll(w: &mut NetWatch<'_>, now: u64) -> NetPoll {
        w.poll_once(now, &AtomicBool::new(false)).unwrap()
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

    fn kinds(dir: &Path, kind: &str) -> Vec<String> {
        events(dir)
            .into_iter()
            .filter(|e| e.kind == kind)
            .map(|e| e.detail)
            .collect()
    }

    fn alerted(dir: &Path) -> Vec<(u64, Vec<String>, Vec<String>)> {
        alerts(dir)
            .into_iter()
            .map(|a| {
                let ops = a
                    .confirmed_by
                    .unwrap()
                    .into_iter()
                    .map(|c| c.operator)
                    .collect();
                (a.index, a.lookalike_names, ops)
            })
            .collect()
    }

    fn state(dir: &Path) -> NetState {
        read_json(&dir.join("state").join("network.json")).unwrap()
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    const M10: &[(u64, &str)] = &[(10, "acmecorp-login.com")];

    #[test]
    fn the_brand_comes_from_the_pinned_table() {
        let mut ev = fx().evidence;
        assert_eq!(
            pinned_brand(&ev, &s(&["AcmeCorp.com"])).unwrap().name,
            "acmecorp"
        );
        let e = pinned_brand(&ev, &s(&["acmecorp.net"])).unwrap_err();
        assert!(e.to_string().contains("no brand in the pinned"), "{e}");
        // Every domain must be the same brand's.
        assert!(pinned_brand(&ev, &s(&["acmecorp.com", "examplebank.com"])).is_err());
        ev.brands.push(brand("acme", "acmecorp.com"));
        let e = pinned_brand(&ev, &s(&["acmecorp.com"])).unwrap_err();
        assert!(e.to_string().contains("(acmecorp, acme)"), "{e}");
    }

    #[test]
    fn an_alert_needs_min_confirming_operators_and_the_certificate_in_the_log() {
        let f = fx();
        let ctx = ctx(&f);
        let mut w = watch(&f, &ctx, 2);
        let now = util::now();
        write_record(&f.n, f.records.path(), 0, 0, &rec("t1", &[0], M10));
        assert_eq!(
            poll(&mut w, now),
            NetPoll {
                alerts: 0,
                pending: 1
            }
        );
        // Another record of the same operator, from its second verifier key: one operator.
        let mut again = rec("t1b", &[0], M10);
        again.verified_at = now - 5;
        write_record(&f.n, f.records.path(), 3, 3, &again);
        assert_eq!(poll(&mut w, now).alerts, 0);
        assert!(alerts(f.out.path()).is_empty());

        write_record(&f.n, f.records.path(), 1, 1, &rec("t1", &[0], M10));
        assert_eq!(
            poll(&mut w, now),
            NetPoll {
                alerts: 1,
                pending: 0
            }
        );
        assert_eq!(
            alerted(f.out.path()),
            vec![(10, s(&["acmecorp-login.com"]), s(&["org-a", "org-b"]))]
        );
        let a = &alerts(f.out.path())[0];
        assert!(a.text.ends_with("confirmed by org-a, org-b"), "{}", a.text);
        // org-a's confirmation is its earliest record.
        let by = a.confirmed_by.as_ref().unwrap();
        assert_eq!(by[0].verified_at, now - 5);
        assert_eq!(by[0].verifier, f.n.keys[3].1.key.to_string());
        assert!(by[1].record.starts_with("sha256:"), "{}", by[1].record);
        // The match is settled, so a third operator's record later changes nothing.
        assert!(state(f.out.path()).settled[LOG].contains_key(&10));
        write_record(&f.n, f.records.path(), 2, 2, &rec("t1", &[0], M10));
        assert_eq!(poll(&mut w, now), NetPoll::default());
        assert_eq!(alerts(f.out.path()).len(), 1);
        // Lag: the records cover both tiles of the log.
        assert_eq!(kinds(f.out.path(), "lag").len(), 1);
        assert!(kinds(f.out.path(), "lag")[0].starts_with("0 tile(s)"));
        // One stats line per poll: the alert's tile was the only one downloaded.
        let stats: Vec<StatsLine> = fs::read_to_string(f.out.path().join("stats.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(stats.len(), 4);
        assert_eq!(stats[0].pending, 1);
        let last = stats.last().unwrap();
        assert_eq!(
            (
                last.tiles_downloaded,
                last.alerts,
                last.pending,
                last.records
            ),
            (1, 1, 0, 4)
        );
    }

    #[test]
    fn a_record_without_the_tile_rescanned_or_not_verified_does_not_count() {
        let f = fx();
        let ctx = ctx(&f);
        let mut w = watch(&f, &ctx, 2);
        write_record(&f.n, f.records.path(), 0, 0, &rec("t1", &[0], M10));
        // The match is in org-b's record, but org-b re-scanned only the other tile.
        write_record(&f.n, f.records.path(), 1, 1, &rec("t1", &[1], M10));
        // org-c re-scanned the tile, but its record is disputed.
        let mut disputed = rec("t1", &[0], M10);
        disputed.status = TaskStatus::Disputed;
        write_record(&f.n, f.records.path(), 2, 2, &disputed);
        // A tile outside the task's range does not count either.
        let mut outside = rec("t9", &[0], M10);
        outside.first_tile = 1;
        outside.tile_count = 1;
        write_record(&f.n, f.records.path(), 2, 2, &outside);
        assert_eq!(poll(&mut w, util::now()).alerts, 0);
        assert!(alerts(f.out.path()).is_empty());

        // The same records with min_confirming 1: org-a alone suffices.
        drop(w);
        let mut w = watch(&f, &ctx, 1);
        assert_eq!(poll(&mut w, util::now()).alerts, 1);
        assert_eq!(alerted(f.out.path())[0].2, s(&["org-a"]));
    }

    #[test]
    fn old_future_differing_and_oversized_records_do_not_count() {
        let f = fx();
        let ctx = ctx(&f);
        let mut w = watch(&f, &ctx, 2);
        let now = util::now();
        write_record(&f.n, f.records.path(), 0, 0, &rec("t1", &[0], M10));
        // org-b's record is older than any a verifier node keeps.
        let mut old = rec("t1", &[0], M10);
        old.verified_at = now - MAX_RECORD_AGE_SECS - 1;
        write_record(&f.n, f.records.path(), 1, 1, &old);
        // org-c's is dated in the future.
        let mut future = rec("t1", &[0], M10);
        future.verified_at = now + MAX_SKEW_SECS + 60;
        write_record(&f.n, f.records.path(), 2, 2, &future);
        // org-a's second key used another engine; org-b's second record is over the task limit.
        let mut other = rec("t2", &[0], M10);
        other.engine = EngineSpec {
            name: "e".into(),
            version: "1".into(),
        };
        write_record(&f.n, f.records.path(), 3, 3, &other);
        let mut big = rec("t3", &[0], M10);
        big.tile_count = MAX_TILES_PER_TASK + 1;
        write_record(&f.n, f.records.path(), 1, 1, &big);
        assert_eq!(poll(&mut w, now).alerts, 0);
        assert_eq!(poll(&mut w, now).alerts, 0);
        let d = kinds(f.out.path(), "evidence_differs");
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(d[0].starts_with("records with engine e/1"), "{}", d[0]);
        let r = kinds(f.out.path(), "record_refused");
        assert_eq!(r.len(), 1, "{r:?}");
        assert!(r[0].contains("a task of 17 tiles"), "{}", r[0]);
        // Once its date has come, the future record counts.
        assert_eq!(poll(&mut w, now + MAX_SKEW_SECS + 60).alerts, 1);
    }

    #[test]
    fn an_invented_match_gives_no_alert() {
        let f = fx();
        let ctx = ctx(&f);
        let mut w = watch(&f, &ctx, 2);
        // Two verifiers sign a match at entry 11, which holds an unrelated certificate, and
        // one at entry 20, which holds a lookalike of another brand.
        let m = &[(11, "acmecorp-login.com"), (20, "acmecorp-x.com")];
        write_record(&f.n, f.records.path(), 0, 0, &rec("t1", &[0], m));
        write_record(&f.n, f.records.path(), 1, 1, &rec("t1", &[0], m));
        // And a confirmed match of the other brand is not this brand's.
        let other = &[(20, "examplebank-secure.net")];
        write_record(&f.n, f.records.path(), 0, 0, &rec("t2", &[0], other));
        write_record(&f.n, f.records.path(), 1, 1, &rec("t2", &[0], other));
        assert_eq!(poll(&mut w, util::now()), NetPoll::default());
        assert!(alerts(f.out.path()).is_empty());
        let e = kinds(f.out.path(), "match_not_in_log");
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(
            e[0].starts_with("entry 11: records of org-a, org-b"),
            "{}",
            e[0]
        );
        assert!(e[1].starts_with("entry 20: "), "{}", e[1]);
        // Settled: not checked again.
        poll(&mut w, util::now());
        assert_eq!(kinds(f.out.path(), "match_not_in_log").len(), 2);
    }

    #[test]
    fn a_record_whose_signer_is_not_the_named_verifier_is_refused() {
        let f = fx();
        let ctx = ctx(&f);
        let mut w = watch(&f, &ctx, 2);
        write_record(&f.n, f.records.path(), 0, 0, &rec("t1", &[0], M10));
        // org-c signs a record that names org-b's verifier.
        write_record(&f.n, f.records.path(), 1, 2, &rec("t1", &[0], M10));
        assert_eq!(poll(&mut w, util::now()).alerts, 0);
        assert!(alerts(f.out.path()).is_empty());
        let e = kinds(f.out.path(), "record_refused");
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("t1-0-1-2.json"), "{}", e[0]);
        // Refused once, not on every poll.
        poll(&mut w, util::now());
        assert_eq!(kinds(f.out.path(), "record_refused").len(), 1);
    }

    #[test]
    fn a_restart_neither_loses_an_alert_nor_repeats_a_certificate_or_an_event() {
        let f = fx();
        let now = util::now();
        {
            let ctx = ctx(&f);
            let mut w = watch(&f, &ctx, 2);
            write_record(&f.n, f.records.path(), 0, 0, &rec("t1", &[0], M10));
            write_record(&f.n, f.records.path(), 1, 1, &rec("t1", &[0], M10));
            // A match that only org-c re-scanned: an event after the wait.
            write_record(
                &f.n,
                f.records.path(),
                2,
                2,
                &rec("t3", &[0], &[(20, "acmecorp-x.com")]),
            );
            assert_eq!(poll(&mut w, now + WAIT).alerts, 1);
            assert_eq!(kinds(f.out.path(), "not_confirmed").len(), 1);
        }
        // Confirmed while the node was down.
        let m300 = &[(300, "acmecorp-verify.net")];
        write_record(&f.n, f.records.path(), 0, 0, &rec("t2", &[1], m300));
        write_record(&f.n, f.records.path(), 2, 2, &rec("t2", &[1], m300));
        {
            let ctx = ctx(&f);
            let mut w = watch(&f, &ctx, 2);
            assert_eq!(poll(&mut w, now + WAIT).alerts, 1);
        }
        // A crash after an alert reached disk but before its match was marked settled: the
        // certificate is not alerted again.
        fs::remove_file(f.out.path().join("state").join("network.json")).unwrap();
        {
            let ctx = ctx(&f);
            let mut w = watch(&f, &ctx, 2);
            assert_eq!(poll(&mut w, now).alerts, 0);
        }
        let got: Vec<u64> = alerts(f.out.path()).iter().map(|a| a.index).collect();
        assert_eq!(got, vec![10, 300]);
        assert_eq!(kinds(f.out.path(), "not_confirmed").len(), 1);
        // Another brand's directory is refused.
        let other = Ctx::open(
            f.out.path(),
            Watched::from_brand(&f.evidence.brands[1]),
            false,
        )
        .unwrap()
        .quiet();
        let e = NetWatch::new(
            &other,
            f.out.path(),
            f.evidence.clone(),
            f.n.manifest.clone(),
            &f.logs,
            NetConfig {
                records: vec![f.records.path().to_owned()],
                min_confirming: 2,
                confirm_wait_secs: 60,
                max_tiles_per_poll: 64,
            },
        )
        .err()
        .unwrap();
        assert!(e.to_string().contains("belongs to brand acmecorp"), "{e}");
    }

    #[test]
    fn an_unconfirmed_match_is_an_event_after_the_wait_and_still_alerted_later() {
        let f = fx();
        let ctx = ctx(&f);
        let mut w = watch(&f, &ctx, 2);
        let now = util::now();
        write_record(&f.n, f.records.path(), 1, 1, &rec("t1", &[0], M10));
        // A match for the brand that no verifier re-scanned.
        write_record(
            &f.n,
            f.records.path(),
            2,
            2,
            &rec("t2", &[], &[(300, "acmecorp-verify.net")]),
        );
        poll(&mut w, now + WAIT - 1);
        assert!(kinds(f.out.path(), "not_confirmed").is_empty());
        poll(&mut w, now + WAIT);
        poll(&mut w, now + WAIT + 1);
        let e = kinds(f.out.path(), "not_confirmed");
        assert_eq!(
            e,
            vec![
                "entry 10: 1 of 2 verifier operators confirmed it (org-b); it is alerted if more confirm it".to_owned(),
                "entry 300: 0 of 2 verifier operators confirmed it (no verifier operator); it is alerted if more confirm it".to_owned(),
            ]
        );
        write_record(&f.n, f.records.path(), 2, 2, &rec("t1", &[0], M10));
        assert_eq!(poll(&mut w, now + WAIT + 2).alerts, 1);
    }

    #[test]
    fn a_capped_tile_is_scanned_here_once() {
        let f = fx();
        let ctx = ctx(&f);
        let mut w = watch(&f, &ctx, 2);
        // Records that cap tile 1 but do not count: disputed, or outside the task.
        let mut disputed = rec("t0", &[], &[]);
        disputed.truncated = vec![1];
        disputed.status = TaskStatus::Disputed;
        write_record(&f.n, f.records.path(), 0, 0, &disputed);
        let mut outside = rec("t0", &[], &[]);
        outside.tile_count = 1;
        outside.truncated = vec![1];
        write_record(&f.n, f.records.path(), 1, 1, &outside);
        assert_eq!(poll(&mut w, util::now()).alerts, 0);
        assert!(kinds(f.out.path(), "truncated_tile").is_empty());
        // A verified record capped tile 1's matches: entry 300 is missing from them.
        let mut r = rec("t1", &[], &[]);
        r.truncated = vec![1];
        write_record(&f.n, f.records.path(), 2, 2, &r);
        assert_eq!(poll(&mut w, util::now()).alerts, 1);
        assert_eq!(
            alerted(f.out.path()),
            vec![(300, s(&["acmecorp-verify.net"]), vec![])]
        );
        let e = kinds(f.out.path(), "truncated_tile");
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with("data tile 1: matches capped in record sha256:"));
        poll(&mut w, util::now());
        assert_eq!(kinds(f.out.path(), "truncated_tile").len(), 1);
    }

    #[test]
    fn downloads_are_limited_per_poll_and_a_refused_tile_is_retried_later() {
        let f = fx();
        let ctx = ctx(&f);
        let mut w = watch_with(&f, &ctx, 2, 1);
        let now = util::now();
        let m = &[(10, "acmecorp-login.com"), (300, "acmecorp-verify.net")];
        write_record(&f.n, f.records.path(), 0, 0, &rec("t1", &[0, 1], m));
        write_record(&f.n, f.records.path(), 1, 1, &rec("t1", &[0, 1], m));
        // Tiles 4 and 5, which the log does not have yet.
        let mut ahead = rec("t2", &[4], &[(1100, "acmecorp-portal.com")]);
        ahead.first_tile = 4;
        write_record(&f.n, f.records.path(), 0, 0, &ahead);
        write_record(&f.n, f.records.path(), 1, 1, &ahead);
        assert_eq!(poll(&mut w, now).alerts, 1);
        assert_eq!(poll(&mut w, now).alerts, 1);
        assert_eq!(poll(&mut w, now).alerts, 0);
        assert_eq!(poll(&mut w, now + 1).alerts, 0);
        let e = kinds(f.out.path(), "tile_not_yet_in_checkpoint");
        assert_eq!(e.len(), 1, "{e:?}");
        // The log grows; the tile is tried again after the wait.
        f.log
            .write()
            .unwrap()
            .extend(&entries(4, 512, &[(588, "acmecorp-portal.com")]))
            .unwrap();
        assert_eq!(poll(&mut w, now + RETRY_MIN_SECS - 1).alerts, 0);
        assert_eq!(poll(&mut w, now + RETRY_MIN_SECS).alerts, 1);
        let got: Vec<u64> = alerts(f.out.path()).iter().map(|a| a.index).collect();
        assert_eq!(got, vec![10, 300, 1100]);
        // A stop before a download leaves the match pending.
        let mut late = rec("t3", &[1], &[(300, "acmecorp-verify.net")]);
        late.task = "t3";
        let stopped = AtomicBool::new(true);
        write_record(&f.n, f.records.path(), 2, 2, &late);
        assert_eq!(w.poll_once(now, &stopped).unwrap().alerts, 0);
    }

    #[test]
    fn a_gap_between_verified_tiles_is_reported_after_the_wait() {
        let f = fx();
        f.log
            .write()
            .unwrap()
            .extend(&entries(4, 512, &[]))
            .unwrap();
        let ctx = ctx(&f);
        let mut w = watch(&f, &ctx, 2);
        let mut a = rec("t1", &[], &[]);
        a.tile_count = 1;
        let mut b = a.clone();
        b.task = "t2";
        b.first_tile = 4;
        write_record(&f.n, f.records.path(), 0, 0, &a);
        write_record(&f.n, f.records.path(), 0, 0, &b);
        let now = util::now();
        poll(&mut w, now);
        assert!(kinds(f.out.path(), "gap").is_empty());
        poll(&mut w, now + WAIT);
        poll(&mut w, now + WAIT + 1);
        let e = kinds(f.out.path(), "gap");
        assert_eq!(
            e,
            vec![
                "tiles 1..3 (3 tile(s)) have no verified record: a match in them cannot be alerted"
                    .to_owned()
            ]
        );
        // Lag: tile 4 is the newest verified one, the log has 6 full tiles.
        assert!(
            kinds(f.out.path(), "lag")[0]
                .starts_with("1 tile(s) between the newest verified tile (4)")
        );
    }

    #[test]
    fn logs_without_records_and_records_without_a_pinned_log_are_events() {
        let f = fx();
        let c = ctx(&f);
        let mut w = watch(&f, &c, 1);
        // No record yet: the pinned log is not covered.
        poll(&mut w, util::now());
        poll(&mut w, util::now());
        assert_eq!(kinds(f.out.path(), "not_covered").len(), 1);
        drop(w);

        let mut f2 = fx();
        f2.logs.clear();
        let ctx2 = ctx(&f2);
        let mut w = watch(&f2, &ctx2, 1);
        write_record(&f2.n, f2.records.path(), 0, 0, &rec("t1", &[0], M10));
        assert_eq!(poll(&mut w, util::now()), NetPoll::default());
        poll(&mut w, util::now());
        assert_eq!(kinds(f2.out.path(), "log_not_pinned").len(), 1);
    }

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        a: BrandWatchArgs,
    }

    #[test]
    fn network_mode_needs_its_inputs_and_refuses_standalone_options() {
        let base = ["x", "--domain", "acmecorp.com"];
        let net = [
            "--records",
            "r",
            "--manifest",
            "m",
            "--root",
            "g",
            "--evidence",
            "e",
        ];
        let parse = |extra: &[&str]| Cli::try_parse_from(base.iter().chain(extra)).map(|c| c.a);
        let a = parse(&net).unwrap();
        assert_eq!(a.min_confirming, 2);
        assert_eq!(a.confirm_wait_secs, 3600);
        assert!(parse(&net[..4]).is_err());
        assert!(parse(&["--manifest", "m"]).is_err());
        for bad in [
            ["--brand-token", "acme"],
            ["--log", "x"],
            ["--logs", "l.json"],
            ["--backfill-tiles", "3"],
        ] {
            let mut v = net.to_vec();
            v.extend(bad);
            assert!(parse(&v).is_err(), "{bad:?}");
        }
        // Network-mode settings are refused without --records; standalone mode is unchanged.
        assert!(parse(&["--min-confirming", "3"]).is_err());
        assert!(parse(&["--confirm-wait-secs", "60"]).is_err());
        let a = parse(&["--backfill-tiles", "3"]).unwrap();
        assert!(a.records.is_empty());
    }
}
