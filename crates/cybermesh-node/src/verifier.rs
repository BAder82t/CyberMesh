//! Independent verifier node.
//!
//! An organisation other than the coordinator's runs this to verify the network's work
//! itself. It follows the issuer's signed tasks and the workers' signed results, settles every
//! task with its **own** engine, evidence, CT log access and secret spot-check seed, and
//! writes verification records signed with its **own** key. Release builders require records
//! from `min_verifiers` distinct verifier operators (trust manifest), so once that quorum is
//! 2 or more, neither the coordinator nor any other single verifier can publish an entry.
//!
//! It never issues or assigns tasks. Faults it proves go into its own records and its own
//! `reputation.json`; they do not change the coordinator's assignments.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cybermesh_analysis::{Engine, EvidenceBundle, engine_spec};
use cybermesh_crypto::{Digest, KeyId, SecretKey, random_bytes};
use cybermesh_network::{
    Acceptance, InboundMessage, NetConfig, NetEvent, NetworkHandle, Topics, keypair_from_seed,
};
use cybermesh_protocol::ct::verify_ct_task;
use cybermesh_protocol::replay::ReplayCache;
use cybermesh_protocol::validate::{peek_payload_type, verify_task};
use cybermesh_protocol::{Clock, Limits, ProtocolError, Role, TrustManifest, payload_type};
use cybermesh_verifier::ct::{CtPolicy, CtTaskVerifier};
use cybermesh_verifier::{
    Policy, ReputationBook, SubmitOutcome, TaskStatus, TaskVerifier, VerificationRecord, VerifierId,
};
use serde::Serialize;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::NodeError;
use crate::config::VerifierConfig;
use crate::coordinator::{
    AnyVerifier, MAX_CT_FINALIZING, ResultMeta, finalize_ct, parse_result, persist_record,
    verifier_identity,
};
use crate::files;
use crate::worker::{allowed_peers, parse_addrs};

/// Results that arrive before their task (gossip does not order topics) are held briefly,
/// within count, byte and per-worker budgets.
const MAX_EARLY_RESULTS: usize = 1024;
const MAX_EARLY_BYTES: usize = 16 << 20;
const MAX_EARLY_PER_WORKER: usize = 32;
const EARLY_RESULT_TTL: Duration = Duration::from_secs(120);
/// Tasks followed at once (any enrolled issuer can publish tasks).
const MAX_PENDING_TASKS: usize = 1024;
/// Settled tasks remembered, so late results are dropped instead of buffered.
const MAX_SETTLED: usize = 20_000;
/// Tasks settled per 250 ms tick (domain tasks are recomputed on the event loop).
const MAX_SETTLES_PER_TICK: usize = 16;
/// CT verifications running or waiting for a permit; further CT tasks wait in `pending`.
const MAX_CT_QUEUED: usize = 8;

/// Everything an independent verifier needs to run.
#[derive(Debug)]
pub struct VerifierSetup {
    pub key: SecretKey,
    pub manifest: TrustManifest,
    pub engine: Engine,
    pub listen: Vec<cybermesh_network::Multiaddr>,
    pub bootstrap: Vec<cybermesh_network::Multiaddr>,
    pub state_dir: PathBuf,
    /// Settle a task this long after first seeing it (four times as long for CT tasks), or
    /// earlier when every assignee has answered.
    pub result_timeout: Duration,
    pub policy: Policy,
    pub ct_policy: CtPolicy,
    /// Secret seed for this verifier's own CT spot checks.
    pub ct_seed: [u8; 32],
    pub clock: Arc<dyn Clock>,
    pub gossip_heartbeat: Duration,
    /// How often unconnected bootstrap peers (the coordinator) are dialled again.
    pub redial: Duration,
    pub manifest_source: Option<files::ManifestSource>,
    /// Exit after this long with nothing in flight, once at least one task was settled
    /// (tests and demos). `None`: run until stopped.
    pub idle_exit: Option<Duration>,
    /// With `idle_exit`: how long to keep waiting for the other verifiers' records of the
    /// tasks this verifier settled (when the manifest requires more than one verifier).
    pub records_wait: Duration,
    /// CT logs this verifier witnesses (`[ct_witness]`).
    pub witness: Option<crate::ct_witness::WitnessSetup>,
    /// CT logs this organisation expects to be followed (`[ct_expect]`); each is also witnessed.
    pub expect: Option<crate::ct_expect::ExpectSetup>,
}

/// Counters written to `verifier-report.json` on exit.
#[derive(Debug, Clone, Default, Serialize)]
pub struct VerifierReport {
    /// When the trust manifest in force expires (Unix seconds); 0 until the first tick.
    pub manifest_expires_at: u64,
    pub verifier: String,
    pub operator: String,
    pub tasks_seen: u64,
    pub tasks_rejected: u64,
    /// Tasks not followed because `MAX_PENDING_TASKS` were in flight.
    pub tasks_dropped: u64,
    /// Tasks whose engine or evidence differs from this verifier's. It cannot recompute
    /// them; their records say `recomputed: false` and do not count towards a release quorum
    /// of 2 or more.
    pub tasks_incompatible: u64,
    pub verified: u64,
    pub disputed: u64,
    pub insufficient: u64,
    pub faults: u64,
    pub results_accepted: u64,
    pub results_rejected: u64,
    pub results_replayed: u64,
    pub results_buffered_early: u64,
    /// Early results dropped because a budget was full, and late results for settled tasks.
    pub results_dropped: u64,
    /// Own records published on the `records` topic (including re-publications).
    pub records_published: u64,
    /// Own records too large for one network message (kept only as files).
    pub records_too_large: u64,
    /// Valid records of other verifiers received and stored in `received-records/`.
    pub records_received: u64,
    /// Records refused from the network (invalid, too old, from the future, store full).
    pub records_refused: u64,
    pub net_bytes_in: u64,
    pub net_bytes_out: u64,
    pub net_dropped_rate_limited: u64,
    pub net_dropped_queue_full: u64,
    /// Connected peers with a negative score at exit: they sent this node provably invalid
    /// messages (network peer scoring).
    pub net_penalised_peers: u64,
    /// CPU time of this process (ms), and what it received from CT logs (bytes after
    /// decompression, requests), for cost comparisons.
    pub cpu_ms: u64,
    pub ct_http_bytes: u64,
    pub ct_http_requests: u64,
    /// Proofs of faults this verifier found, published on the `faults` topic for the
    /// coordinator to confirm; and faults it could not prove (results not kept, too large).
    pub fault_proofs_published: u64,
    pub fault_proofs_skipped: u64,
    /// Workers proven to have equivocated on a task this verifier had already settled.
    pub late_faults: Vec<cybermesh_verifier::FaultRecord>,
    /// CT log witnessing (`[ct_witness]`), including proven split views.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ct_witness: Option<crate::ct_witness::WitnessStats>,
    /// Expected CT logs (`[ct_expect]`): how far behind the verified head the tasking is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ct_expect: Option<Vec<crate::ct_expect::LogStatus>>,
    #[serde(skip)]
    pub records: Vec<(Digest, VerificationRecord)>,
    /// The other verifiers' records received (also in `received-records/`).
    #[serde(skip)]
    pub received: Vec<(Digest, VerificationRecord)>,
}

/// Loads a verifier from its configuration file.
pub fn setup_from_config(
    cfg: &VerifierConfig,
    clock: Arc<dyn Clock>,
) -> Result<VerifierSetup, NodeError> {
    let key = SecretKey::read_from_file(&cfg.key)?;
    let (manifest, _) = files::load_manifest_checked(
        &cfg.manifest,
        &cfg.governance_root,
        &cfg.state_dir.join("manifest-state.json"),
        clock.now(),
    )?;
    verifier_identity(&manifest, &key)?;
    cfg.policy.validate().map_err(NodeError::Config)?;
    let evidence = EvidenceBundle::load(&cfg.evidence_dir)?;
    cfg.ct_policy
        .check_brands(&evidence)
        .map_err(|e| NodeError::Config(format!("ct_policy: {e}")))?;
    let witness = crate::ct_witness::setup_from_config(cfg.ct_witness.as_ref(), None, &evidence)?;
    let expect = expect_setup(cfg.ct_expect.as_ref(), witness.as_ref())?;
    Ok(VerifierSetup {
        key,
        witness,
        expect,
        engine: Engine::new(evidence),
        manifest,
        listen: parse_addrs(&cfg.listen)?,
        bootstrap: parse_addrs(&cfg.bootstrap)?,
        state_dir: cfg.state_dir.clone(),
        result_timeout: Duration::from_secs(cfg.result_timeout_secs),
        policy: cfg.policy.clone(),
        ct_policy: cfg.ct_policy.clone(),
        ct_seed: random_bytes::<32>()?,
        clock,
        gossip_heartbeat: Duration::from_millis(700),
        redial: Duration::from_secs(5),
        manifest_source: Some(files::ManifestSource {
            manifest: cfg.manifest.clone(),
            governance_root: cfg.governance_root.clone(),
        }),
        idle_exit: cfg.idle_exit_secs.map(Duration::from_secs),
        records_wait: Duration::from_secs(cfg.records_wait_secs),
    })
}

/// Checks `[ct_expect]` against what the verifier witnesses: it compares a log's head with its tasks,
/// so every expected log needs a head.
fn expect_setup(
    cfg: Option<&crate::config::CtExpectConfig>,
    witness: Option<&crate::ct_witness::WitnessSetup>,
) -> Result<Option<crate::ct_expect::ExpectSetup>, NodeError> {
    let Some(c) = cfg else {
        return Ok(None);
    };
    let err = |m: String| NodeError::Config(format!("ct_expect: {m}"));
    if c.logs.is_empty() {
        return Err(err("logs must name at least one CT log".into()));
    }
    if c.logs.len() > crate::ct_witness::MAX_WITNESSED_LOGS {
        return Err(err(format!(
            "at most {} logs",
            crate::ct_witness::MAX_WITNESSED_LOGS
        )));
    }
    if c.max_lag_tiles == 0 || c.max_idle_secs == 0 {
        return Err(err(
            "max_lag_tiles and max_idle_secs must be at least 1".into()
        ));
    }
    let mut logs = c.logs.clone();
    logs.sort_unstable();
    logs.dedup();
    for l in &logs {
        let witnessed = witness.is_some_and(|w| w.logs.iter().any(|x| &x.log_id == l));
        if !witnessed {
            return Err(err(format!(
                "log {l} is not in [ct_witness]: the head to compare with comes from witnessing it"
            )));
        }
    }
    Ok(Some(crate::ct_expect::ExpectSetup {
        logs,
        max_lag_tiles: c.max_lag_tiles,
        max_idle_secs: c.max_idle_secs,
    }))
}

/// (task id, attempt, task payload digest). The digest stops a different task that reuses
/// an id (from another enrolled issuer) from displacing the real one.
type TaskKey = (String, u32, Digest);

struct Pending {
    verifier: AnyVerifier,
    deadline: Instant,
    /// The signed task and results, for proofs of the faults found.
    evidence: crate::fault_proofs::Evidence,
    /// Per worker: its accepted result's digest, and the digest of what it asserted.
    accepted: BTreeMap<KeyId, (Digest, Digest)>,
}

/// A result held until its task arrives.
struct Early {
    at: Instant,
    worker: KeyId,
    payload_digest: Digest,
    claims: Option<Digest>,
    bytes: Vec<u8>,
}

struct CtFinalized {
    record: Option<VerificationRecord>,
    missing: Vec<KeyId>,
    evidence: Arc<crate::fault_proofs::Evidence>,
}

struct Verifier {
    s: VerifierSetup,
    id: VerifierId,
    topics: Topics,
    limits: Limits,
    engine_arc: Arc<Engine>,
    pending: BTreeMap<TaskKey, Pending>,
    /// Settled tasks -> forget after (unix seconds).
    settled: HashMap<TaskKey, u64>,
    /// Evidence of settled tasks, to prove a worker's later contradicting result.
    late: crate::fault_proofs::SettledEvidence<TaskKey>,
    early: HashMap<TaskKey, Vec<Early>>,
    early_count: usize,
    early_bytes: usize,
    early_per_worker: HashMap<KeyId, usize>,
    early_order: VecDeque<(Instant, TaskKey)>,
    replay: ReplayCache,
    reputation: ReputationBook,
    report: VerifierReport,
    ct_permits: Arc<tokio::sync::Semaphore>,
    ct_done: tokio::sync::mpsc::UnboundedSender<CtFinalized>,
    ct_finalizing: usize,
    last_activity: Instant,
    records_in: crate::records::RecordStore,
    records_out: crate::records::RecordPublisher,
    witness: Option<crate::ct_witness::Witness>,
    /// Expected CT logs and what has been seen of their tasks (`[ct_expect]`).
    expect: Option<crate::ct_expect::CtExpectWatch>,
    witness_tx: tokio::sync::mpsc::UnboundedSender<crate::ct_witness::JobOutcome>,
    fault_out: crate::fault_proofs::ProofOutbox,
}

impl Verifier {
    /// `[ct_expect]`: compares each expected log's verified head with the tasks seen for it, logs
    /// what is due, and updates the report. Says nothing about a log whose head is not known yet.
    fn check_expected_logs(&mut self) {
        let (Some(expect), witness) = (&mut self.expect, &self.witness) else {
            return;
        };
        let now = self.s.clock.now();
        let (notices, status) = expect.check(now, |log| witness.as_ref()?.head_size(log));
        for n in &notices {
            n.log();
        }
        expect.persist(now);
        self.report.ct_expect = Some(status);
    }

    fn persist_reputation(&self) {
        if let Err(e) =
            files::write_json(&self.s.state_dir.join("reputation.json"), &self.reputation)
        {
            warn!(error = %e, "failed to persist reputation");
        }
    }

    /// Authenticates a task message; returns its key, expiry and a verifier for it.
    fn parse_task(
        &mut self,
        data: &[u8],
        now: u64,
    ) -> Result<(TaskKey, u64, Result<AnyVerifier, ProtocolError>), ProtocolError> {
        let pins = &self.s.engine.evidence().pins;
        if peek_payload_type(data, &self.limits).as_deref() == Some(payload_type::CT_TASK) {
            let v = verify_ct_task(data, &self.s.manifest, now, &self.limits)?;
            let t = v.message;
            if t.engine != engine_spec() || &t.evidence != pins {
                self.report.tasks_incompatible += 1;
            }
            let key = (t.task_id.clone(), t.attempt, v.payload_digest);
            let exp = t.expires_at;
            let ver = CtTaskVerifier::new(
                t,
                v.payload_digest,
                self.id.clone(),
                self.s.ct_policy.clone(),
                self.s.policy.clone(),
                self.limits.clone(),
            )
            .map(AnyVerifier::Ct);
            Ok((key, exp, ver))
        } else {
            // `verify_task` accepts only domain-risk-assessment tasks.
            let v = verify_task(data, &self.s.manifest, now, &self.limits)?;
            let t = v.message;
            if t.engine != engine_spec() || &t.evidence != pins {
                self.report.tasks_incompatible += 1;
            }
            let key = (t.task_id.clone(), t.attempt, v.payload_digest);
            let exp = t.expires_at;
            let ver = TaskVerifier::new(
                t,
                v.payload_digest,
                self.id.clone(),
                self.s.policy.clone(),
                self.limits.clone(),
            )
            .map(AnyVerifier::Domain);
            Ok((key, exp, ver))
        }
    }

    async fn on_task(&mut self, net: &NetworkHandle, m: &InboundMessage) {
        let now = self.s.clock.now();
        if now >= self.s.manifest.expires_at {
            net.report(m, Acceptance::Ignore).await;
            return;
        }
        let (key, expires_at, verifier) = match self.parse_task(&m.data, now) {
            Ok(x) => x,
            Err(e) => {
                self.report.tasks_rejected += 1;
                debug!(error = %e, "rejected task message");
                net.report(m, crate::blame(e.proves_misbehaviour())).await;
                return;
            }
        };
        if self.pending.contains_key(&key) || self.settled.contains_key(&key) {
            net.report(m, Acceptance::Ignore).await;
            return;
        }
        if self.pending.len() >= MAX_PENDING_TASKS {
            self.report.tasks_dropped += 1;
            warn!(task = %key.0, "too many tasks in flight; not following this one");
            net.report(m, Acceptance::Ignore).await;
            return;
        }
        let Ok(verifier) = verifier else {
            net.report(m, Acceptance::Ignore).await;
            return;
        };
        // Only tasks actually followed enter the replay cache.
        let forget = expires_at.saturating_add(self.limits.max_clock_skew_secs);
        if self.replay.check_and_insert(key.2, forget, now).is_err() {
            net.report(m, Acceptance::Ignore).await;
            return;
        }
        net.report(m, Acceptance::Accept).await;
        self.last_activity = Instant::now();
        self.report.tasks_seen += 1;
        if let (AnyVerifier::Ct(v), Some(expect)) = (&verifier, &mut self.expect) {
            let t = v.task();
            let head = self.witness.as_ref().and_then(|w| w.head_size(&t.log_id));
            expect.record_task(&t.log_id, t.first_tile, t.tile_count, now, head);
        }
        let timeout = match verifier {
            AnyVerifier::Ct(_) => self.s.result_timeout * 4,
            AnyVerifier::Domain(_) => self.s.result_timeout,
        };
        self.pending.insert(
            key.clone(),
            Pending {
                verifier,
                deadline: Instant::now() + timeout,
                evidence: crate::fault_proofs::Evidence::new(m.data.clone()),
                accepted: BTreeMap::new(),
            },
        );
        debug!(task = %key.0, attempt = key.1, "following task");
        // Results that arrived before the task.
        if let Some(early) = self.early.remove(&key) {
            for e in early {
                self.release_early_budget(&e);
                self.submit(&key, &e.bytes, (&e.worker, e.payload_digest, e.claims), now);
            }
        }
        self.settle_if_complete(&key);
    }

    fn release_early_budget(&mut self, e: &Early) {
        self.early_count = self.early_count.saturating_sub(1);
        self.early_bytes = self.early_bytes.saturating_sub(e.bytes.len());
        if let Some(n) = self.early_per_worker.get_mut(&e.worker) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.early_per_worker.remove(&e.worker);
            }
        }
    }

    /// `result` is the result's worker, payload digest, and the digest of what it asserts.
    fn submit(
        &mut self,
        key: &TaskKey,
        bytes: &[u8],
        result: (&KeyId, Digest, Option<Digest>),
        now: u64,
    ) -> Option<SubmitOutcome> {
        let (worker, payload_digest, claims) = result;
        let p = self.pending.get_mut(key)?;
        let forget = p.verifier.expires_at().saturating_add(3600);
        let outcome = p.verifier.submit(bytes, &self.s.manifest, now);
        // Accepted results may later prove an incorrect result; faulting ones prove theirs.
        if matches!(outcome, SubmitOutcome::Accepted | SubmitOutcome::Fault(_)) {
            p.evidence.keep(payload_digest, bytes);
        }
        match &outcome {
            SubmitOutcome::Accepted => {
                if let Some(c) = claims {
                    p.accepted.insert(worker.clone(), (payload_digest, c));
                }
                self.report.results_accepted += 1;
                // Only accepted results enter the replay cache, so rejected junk cannot
                // fill it and lock out new tasks.
                let _ = self.replay.check_and_insert(payload_digest, forget, now);
            }
            SubmitOutcome::Duplicate => {}
            SubmitOutcome::Rejected(r) => {
                self.report.results_rejected += 1;
                debug!(reason = %r, "result rejected");
            }
            SubmitOutcome::Fault(k) => {
                self.report.results_rejected += 1;
                warn!(kind = ?k, "result proves a fault");
            }
        }
        Some(outcome)
    }

    async fn on_result(&mut self, net: &NetworkHandle, m: &InboundMessage) {
        let now = self.s.clock.now();
        let meta = match parse_result(&m.data, &self.s.manifest, now, &self.limits) {
            Ok(v) => v,
            Err(e) => {
                self.report.results_rejected += 1;
                debug!(error = %e, "rejected result message");
                net.report(m, crate::blame(e.proves_misbehaviour())).await;
                return;
            }
        };
        if self.replay.contains(&meta.payload_digest) {
            self.report.results_replayed += 1;
            net.report(m, Acceptance::Ignore).await;
            return;
        }
        let key = (meta.task_id.clone(), meta.attempt, meta.task_digest);
        if self.settled.contains_key(&key) {
            // Late: this verifier has already signed its record for the task. It still
            // proves a worker that now asserts something else than its accepted result.
            self.report.results_dropped += 1;
            self.on_late_result(&key, &meta, &m.data);
            net.report(m, Acceptance::Ignore).await;
            return;
        }
        self.last_activity = Instant::now();
        let result = (&meta.worker, meta.payload_digest, meta.claims);
        let Some(outcome) = self.submit(&key, &m.data, result, now) else {
            self.buffer_early(key, meta.worker, meta.payload_digest, meta.claims, &m.data);
            net.report(m, Acceptance::Ignore).await;
            return;
        };
        let acc = match outcome {
            SubmitOutcome::Accepted => Acceptance::Accept,
            SubmitOutcome::Duplicate => Acceptance::Ignore,
            SubmitOutcome::Rejected(r) => crate::blame(r.misbehaviour),
            SubmitOutcome::Fault(_) => Acceptance::Reject,
        };
        net.report(m, acc).await;
        self.settle_if_complete(&key);
    }

    /// Holds an authenticated result whose task has not arrived yet, within budgets.
    fn buffer_early(
        &mut self,
        key: TaskKey,
        worker: KeyId,
        payload_digest: Digest,
        claims: Option<Digest>,
        bytes: &[u8],
    ) {
        let per_worker = self.early_per_worker.get(&worker).copied().unwrap_or(0);
        if self.early_count >= MAX_EARLY_RESULTS
            || self.early_bytes.saturating_add(bytes.len()) > MAX_EARLY_BYTES
            || per_worker >= MAX_EARLY_PER_WORKER
        {
            self.report.results_dropped += 1;
            return;
        }
        let at = Instant::now();
        self.early_count += 1;
        self.early_bytes += bytes.len();
        self.early_per_worker.insert(worker.clone(), per_worker + 1);
        self.early.entry(key.clone()).or_default().push(Early {
            at,
            worker,
            payload_digest,
            claims,
            bytes: bytes.to_vec(),
        });
        self.early_order.push_back((at, key));
        self.report.results_buffered_early += 1;
    }

    /// A result for a task already settled here. If its worker's accepted result asserted
    /// something else, the worker equivocated: the verifier quarantines it and publishes a
    /// proof for the coordinator to confirm.
    fn on_late_result(&mut self, key: &TaskKey, meta: &ResultMeta, bytes: &[u8]) {
        let Some(claims) = meta.claims else { return };
        let Some((prior, evidence)) =
            self.late
                .contradiction(key, &meta.worker, meta.payload_digest, claims)
        else {
            return;
        };
        let fault = cybermesh_verifier::FaultRecord {
            worker: meta.worker.clone(),
            operator: meta.operator.clone(),
            kind: cybermesh_verifier::FaultKind::Equivocation,
            evidence: vec![prior, meta.payload_digest],
        };
        warn!(worker = %fault.worker.short(), task = %key.0, "late equivocation proven; worker quarantined");
        self.reputation
            .record_fault(&fault, &format!("task {} (late result)", key.0));
        self.persist_reputation();
        self.report.faults += 1;
        let mut ev = (*evidence).clone();
        ev.keep(meta.payload_digest, bytes);
        self.queue_fault_proofs(std::slice::from_ref(&fault), &ev);
        let path = self.s.state_dir.join("faults").join(format!(
            "{}-{}.json",
            key.0,
            fault.worker.short()
        ));
        let _ = files::write_json(&path, &fault);
        self.report.late_faults.push(fault);
    }

    fn settle_if_complete(&mut self, key: &TaskKey) {
        if self
            .pending
            .get(key)
            .is_some_and(|p| p.verifier.is_complete())
        {
            self.settle(key);
        }
    }

    /// Publishes proofs of the faults this verifier found, so the coordinator can confirm
    /// them and stop assigning work to the worker.
    fn queue_fault_proofs(
        &mut self,
        faults: &[cybermesh_verifier::FaultRecord],
        evidence: &crate::fault_proofs::Evidence,
    ) {
        if faults.is_empty() {
            return;
        }
        let (proofs, skipped) = evidence.proofs(
            faults,
            &self.s.manifest.network_id,
            &self.s.key,
            self.s.clock.now(),
            self.limits.max_envelope_bytes,
        );
        self.report.fault_proofs_skipped += skipped as u64;
        self.fault_out.queue(proofs);
    }

    fn remember_settled(&mut self, key: TaskKey, forget_after: u64) {
        if self.settled.len() >= MAX_SETTLED {
            let now = self.s.clock.now();
            self.settled.retain(|_, f| *f > now);
        }
        if self.settled.len() < MAX_SETTLED {
            self.settled.insert(key, forget_after);
        }
    }

    fn settle(&mut self, key: &TaskKey) {
        let Some(Pending {
            verifier,
            evidence,
            accepted,
            ..
        }) = self.pending.remove(key)
        else {
            return;
        };
        let now = self.s.clock.now();
        let missing = verifier.missing();
        let forget_after = verifier.expires_at().saturating_add(3600);
        self.remember_settled(key.clone(), forget_after);
        let evidence = Arc::new(evidence);
        self.late
            .keep(key.clone(), Arc::clone(&evidence), accepted, forget_after);
        match verifier {
            AnyVerifier::Domain(v) => {
                let record = v.finalize(Some(&self.s.engine), now);
                let faults = record.faults.clone();
                self.apply_record(record, &missing);
                self.queue_fault_proofs(&faults, &evidence);
            }
            AnyVerifier::Ct(v) => {
                self.ct_finalizing += 1;
                // A log proven to show a split view is not relied on: the task is settled
                // as without log access (disagreement disputed, nothing confirmed).
                let split = self
                    .witness
                    .as_ref()
                    .is_some_and(|w| w.is_split(&v.task().log_id));
                let log = self
                    .s
                    .engine
                    .evidence()
                    .ct_logs
                    .iter()
                    .find(|l| l.log_id == v.task().log_id && !split)
                    .cloned();
                let engine = Arc::clone(&self.engine_arc);
                let seed = self.s.ct_seed;
                let permits = Arc::clone(&self.ct_permits);
                let tx = self.ct_done.clone();
                tokio::spawn(async move {
                    let _permit = permits.acquire_owned().await.ok();
                    let record = tokio::task::spawn_blocking(move || {
                        finalize_ct(v, &engine, log.as_ref(), &seed, now, None)
                    })
                    .await
                    .ok();
                    let _ = tx.send(CtFinalized {
                        record,
                        missing,
                        evidence,
                    });
                });
            }
        }
    }

    /// Settles tasks past their deadline, a bounded number per tick. CT tasks wait while
    /// `MAX_CT_QUEUED` CT verifications are already running or queued.
    fn settle_due(&mut self) {
        let now = Instant::now();
        let ct_busy = self.ct_finalizing >= MAX_CT_QUEUED;
        let due: Vec<TaskKey> = self
            .pending
            .iter()
            .filter(|(_, p)| now >= p.deadline)
            .filter(|(_, p)| !(ct_busy && matches!(p.verifier, AnyVerifier::Ct(_))))
            .map(|(k, _)| k.clone())
            .take(MAX_SETTLES_PER_TICK)
            .collect();
        for k in due {
            if self.ct_finalizing >= MAX_CT_QUEUED
                && self
                    .pending
                    .get(&k)
                    .is_some_and(|p| matches!(p.verifier, AnyVerifier::Ct(_)))
            {
                continue;
            }
            self.settle(&k);
        }
    }

    fn apply_record(&mut self, record: VerificationRecord, missing: &[KeyId]) {
        self.last_activity = Instant::now();
        self.reputation.record_missed(missing);
        self.reputation.apply(&record);
        self.persist_reputation();
        self.report.faults += record.faults.len() as u64;
        match record.status {
            TaskStatus::Verified => self.report.verified += 1,
            TaskStatus::Disputed => self.report.disputed += 1,
            TaskStatus::Insufficient => self.report.insufficient += 1,
        }
        for f in &record.faults {
            warn!(worker = %f.worker.short(), operator = %f.operator, kind = ?f.kind, "provable fault");
        }
        match persist_record(&self.s.state_dir.join("records"), &record, &self.s.key) {
            Ok((d, env)) => {
                self.records_out.queue(env, record.verified_at);
                info!(task = %record.task_id, status = ?record.status, recomputed = record.recomputed, published = record.publishable().count(), "task verified independently");
                self.report.records.push((d, record));
            }
            Err(e) => warn!(error = %e, "failed to persist verification record"),
        }
    }

    /// Other verifier operators whose records each settled task needs for a release.
    fn records_needed(&self) -> usize {
        let quorum = usize::from(self.s.manifest.min_verifiers);
        let available = self.s.manifest.verifier_operators().len();
        quorum.min(available).saturating_sub(1)
    }

    async fn on_record(&mut self, net: &NetworkHandle, m: &InboundMessage) {
        use crate::records::Received;
        let now = self.s.clock.now();
        let acc = match self.records_in.accept(&m.data, &self.s.manifest, now) {
            Received::Stored { operator } => {
                self.report.records_received += 1;
                debug!(%operator, "verification record received");
                Acceptance::Accept
            }
            Received::Duplicate | Received::Own => Acceptance::Ignore,
            Received::Ignored(e) => {
                // Not proof of misbehaviour (quota, clocks, manifest lag, local IO).
                self.report.records_refused += 1;
                debug!(error = %e, "verification record not stored");
                Acceptance::Ignore
            }
            Received::Rejected(e) => {
                self.report.records_refused += 1;
                debug!(error = %e, "refused verification record");
                Acceptance::Reject
            }
        };
        net.report(m, acc).await;
    }

    async fn on_checkpoint(&mut self, net: &NetworkHandle, m: &InboundMessage) {
        let acc = match &mut self.witness {
            Some(w) => w.on_message(&m.data, &self.s.manifest, self.s.clock.now()),
            None => Acceptance::Ignore,
        };
        net.report(m, acc).await;
    }

    fn expire_early_results(&mut self) {
        while let Some((at, _)) = self.early_order.front() {
            if at.elapsed() < EARLY_RESULT_TTL {
                break;
            }
            let Some((at, key)) = self.early_order.pop_front() else {
                break;
            };
            let Some(mut list) = self.early.remove(&key) else {
                continue;
            };
            let (expired, kept): (Vec<Early>, Vec<Early>) =
                list.drain(..).partition(|e| e.at == at);
            for e in &expired {
                self.release_early_budget(e);
            }
            if !kept.is_empty() {
                self.early.insert(key, kept);
            }
        }
        let now = self.s.clock.now();
        if self.settled.len() > MAX_SETTLED / 2 {
            self.settled.retain(|_, f| *f > now);
        }
        self.late.expire(now);
    }
}

/// Runs an independent verifier until `shutdown` flips (or, with `idle_exit`, until idle).
pub async fn run_verifier(
    setup: VerifierSetup,
    mut shutdown: watch::Receiver<bool>,
) -> Result<VerifierReport, NodeError> {
    let id = verifier_identity(&setup.manifest, &setup.key)?;
    let topics = Topics::for_network(&setup.manifest.network_id);
    let keypair = keypair_from_seed(&setup.key.seed())?;
    let net_cfg = NetConfig {
        listen: setup.listen.clone(),
        bootstrap: setup.bootstrap.clone(),
        allowed_peers: allowed_peers(&setup.manifest, &id.key),
        subscribe: [
            topics.tasks.clone(),
            topics.results.clone(),
            topics.records.clone(),
        ]
        .into_iter()
        .chain(setup.witness.is_some().then(|| topics.checkpoints.clone()))
        .collect(),
        heartbeat: setup.gossip_heartbeat,
        redial_interval: setup.redial,
        // Same per-author allowance as the coordinator: results arrive in bursts.
        per_peer_burst: 4096,
        per_peer_refill_per_sec: 256,
        ..NetConfig::default()
    };
    let net = cybermesh_network::spawn(keypair, net_cfg)?;
    std::fs::create_dir_all(setup.state_dir.join("records"))
        .map_err(|e| NodeError::Io(e.to_string()))?;
    let rep_path = setup.state_dir.join("reputation.json");
    let reputation: ReputationBook = if rep_path.exists() {
        files::read_json(&rep_path)?
    } else {
        ReputationBook::default()
    };
    info!(verifier = %id.key.short(), operator = %id.operator, peer = %net.local_peer_id, "independent verifier started");
    let (ct_done, mut ct_rx) = tokio::sync::mpsc::unbounded_channel::<CtFinalized>();
    let max_message = Limits::default().max_envelope_bytes;
    let records_in = crate::records::RecordStore::open(
        &setup.state_dir.join("received-records"),
        id.key.clone(),
        &setup.manifest,
        max_message,
        setup.clock.now(),
    )?;
    let mut records_out = crate::records::RecordPublisher::new(max_message);
    records_out.load_recent(&setup.state_dir.join("records"), setup.clock.now());
    let witness = match &setup.witness {
        Some(ws) => Some(crate::ct_witness::Witness::new(
            ws,
            &setup.key,
            &setup.manifest.network_id,
            &setup.state_dir,
        )?),
        None => None,
    };
    if let Some(w) = &witness {
        crate::ct_witness::log_started(w);
    }
    let expect = setup.expect.clone().map(|e| {
        crate::ct_expect::CtExpectWatch::new(e, Some(setup.state_dir.clone()), setup.clock.now())
    });
    let (witness_tx, mut witness_rx) =
        tokio::sync::mpsc::unbounded_channel::<crate::ct_witness::JobOutcome>();
    let mut v = Verifier {
        witness,
        expect,
        witness_tx,
        fault_out: crate::fault_proofs::ProofOutbox::default(),
        records_in,
        records_out,
        report: VerifierReport {
            verifier: id.key.to_string(),
            operator: id.operator.to_string(),
            ..VerifierReport::default()
        },
        engine_arc: Arc::new(setup.engine.clone()),
        id,
        topics,
        limits: Limits::default(),
        pending: BTreeMap::new(),
        settled: HashMap::new(),
        late: crate::fault_proofs::SettledEvidence::default(),
        early: HashMap::new(),
        early_count: 0,
        early_bytes: 0,
        early_per_worker: HashMap::new(),
        early_order: VecDeque::new(),
        replay: ReplayCache::new(200_000),
        reputation,
        ct_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CT_FINALIZING)),
        ct_done,
        ct_finalizing: 0,
        last_activity: Instant::now(),
        s: setup,
    };
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut manifest_tick = tokio::time::interval(Duration::from_secs(60));
    let mut expiry =
        crate::expiry::ExpiryWatch::new(v.s.manifest_source.as_ref().map(|s| s.manifest.clone()));
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            ev = net.next_event() => match ev {
                Some(NetEvent::Message(m)) => {
                    if m.topic == v.topics.tasks {
                        v.on_task(&net, &m).await;
                    } else if m.topic == v.topics.results {
                        v.on_result(&net, &m).await;
                    } else if m.topic == v.topics.records {
                        v.on_record(&net, &m).await;
                    } else if m.topic == v.topics.checkpoints {
                        v.on_checkpoint(&net, &m).await;
                    } else {
                        net.report(&m, Acceptance::Ignore).await;
                    }
                }
                Some(NetEvent::Listening(a)) => info!(%a, "listening"),
                Some(_) => {}
                None => break,
            },
            Some(o) = witness_rx.recv() => {
                if let Some(w) = &mut v.witness {
                    for sv in w.on_outcome(o, v.s.clock.now()) {
                        warn!(log = %sv.log_id, "CT tasks of this log are now settled without log access");
                    }
                }
            }
            Some(done) = ct_rx.recv() => {
                v.ct_finalizing = v.ct_finalizing.saturating_sub(1);
                match done.record {
                    Some(r) => {
                        let faults = r.faults.clone();
                        v.apply_record(r, &done.missing);
                        v.queue_fault_proofs(&faults, &done.evidence);
                    }
                    None => warn!("CT verification failed internally; task dropped"),
                }
            }
            _ = manifest_tick.tick() => {
                v.records_in.prune(v.s.clock.now());
                if let Some(src) = v.s.manifest_source.clone() {
                    match files::reload_manifest(&src, &v.s.manifest, v.s.clock.now()) {
                        files::Reload::Updated(m) => {
                            info!(sequence = m.sequence, "loaded newer trust manifest");
                            if m.key_with_role(&v.id.key, Role::Verifier).is_none() {
                                warn!("this verifier's key is revoked or lost its role; stopping");
                                break;
                            }
                            net.set_allowed(allowed_peers(&m, &v.id.key)).await;
                            // Records of verifiers no longer enrolled are dropped.
                            if let Err(e) = v.records_in.rescan(&m, v.s.clock.now()) {
                                warn!(error = %e, "failed to re-check received records");
                            }
                            if let Err(e) = files::persist_manifest_state(&v.s.state_dir.join("manifest-state.json"), &m) {
                                warn!(error = %e, "failed to persist manifest state");
                            }
                            v.s.manifest = m;
                        }
                        files::Reload::Equivocation => {
                            warn!("manifest with the current sequence but different content; ignored");
                        }
                        files::Reload::Unchanged => {}
                    }
                }
                v.report.manifest_expires_at = v.s.manifest.expires_at;
                if let Some(notice) = expiry.due(v.s.manifest.expires_at, v.s.clock.now()) {
                    notice.log();
                }
            }
            _ = tick.tick() => {
                v.settle_due();
                v.expire_early_results();
                v.records_out.republish_due(
                    v.s.clock.now(),
                    crate::records::REPUBLISH_EVERY,
                    crate::records::REPUBLISH_WINDOW_SECS,
                );
                // Fault proofs first: the coordinator should receive a proof before the
                // records that let it finish.
                v.fault_out.flush(&net, &v.topics.faults).await;
                v.records_out.flush(&net, &v.topics.records).await;
                if let Some(w) = &mut v.witness {
                    let now = v.s.clock.now();
                    crate::ct_witness::start_jobs(w, &v.witness_tx, now);
                    crate::ct_witness::publish_due(w, &net, &v.topics.checkpoints, now).await;
                }
                v.check_expected_logs();
                if let Some(idle) = v.s.idle_exit
                    && v.report.tasks_seen > 0
                    && v.pending.is_empty()
                    && v.ct_finalizing == 0
                    && (v.records_needed() == 0 || v.records_out.is_idle())
                    && v.last_activity.elapsed() >= idle
                {
                    // Stay for the other verifiers' records (bounded), so this organisation's
                    // release signer can build from this node alone.
                    let own: Vec<(String, Digest)> = v
                        .report
                        .records
                        .iter()
                        .map(|(_, r)| (r.task_id.clone(), r.task_digest))
                        .collect();
                    let complete = crate::records::quorum_records_present(
                        &v.records_in,
                        &own,
                        &v.id.operator,
                        v.records_needed(),
                    );
                    if complete || v.last_activity.elapsed() >= idle + v.s.records_wait {
                        if !complete {
                            warn!("leaving before every task has the other verifiers' records");
                        }
                        break;
                    }
                }
            }
        }
    }
    v.persist_reputation();
    v.report.records_published = v.records_out.published;
    v.report.records_too_large = v.records_out.too_large;
    v.report.received = std::mem::take(&mut v.records_in.received);
    let snap = net.stats.snapshot();
    v.report.net_bytes_in = snap.bytes_in;
    v.report.net_bytes_out = snap.bytes_out;
    v.report.net_dropped_rate_limited = snap.dropped_rate_limited;
    v.report.net_dropped_queue_full = snap.dropped_queue_full;
    v.report.net_penalised_peers = snap.penalised_peers;
    v.report.cpu_ms = crate::governor::process_cpu_ms();
    (v.report.ct_http_bytes, v.report.ct_http_requests) = cybermesh_ct::http::transfer_totals();
    v.report.ct_witness = v.witness.as_ref().map(|w| w.stats.clone());
    v.check_expected_logs();
    v.report.fault_proofs_published = v.fault_out.published;
    v.report.fault_proofs_skipped += v.fault_out.dropped;
    let _ = files::write_json(&v.s.state_dir.join("verifier-report.json"), &v.report);
    net.shutdown().await;
    Ok(v.report)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use cybermesh_analysis::EvidenceBundle;
    use cybermesh_protocol::SystemClock;
    use cybermesh_protocol::testkit::TestNetwork;

    use super::*;

    fn verifier() -> Verifier {
        let net = TestNetwork::new(&[("org-a", 1), ("org-b", 1), ("org-c", 1)], 1_800_000_000);
        verifier_on(&net, Arc::new(SystemClock))
    }

    fn verifier_on(net: &TestNetwork, clock: Arc<dyn Clock>) -> Verifier {
        let (key, op) = &net.other_verifiers[0];
        let (ct_done, _rx) = tokio::sync::mpsc::unbounded_channel();
        Verifier {
            s: VerifierSetup {
                key: SecretKey::from_seed(&key.seed()),
                manifest: net.manifest.clone(),
                engine: Engine::new(EvidenceBundle::default()),
                listen: vec![],
                bootstrap: vec![],
                state_dir: std::env::temp_dir(),
                result_timeout: Duration::from_secs(5),
                policy: Policy::default(),
                ct_policy: CtPolicy::default(),
                ct_seed: [1; 32],
                clock,
                gossip_heartbeat: Duration::from_millis(100),
                redial: Duration::from_secs(5),
                manifest_source: None,
                idle_exit: None,
                records_wait: Duration::from_secs(1),
                witness: None,
                expect: None,
            },
            id: VerifierId {
                key: key.key_id(),
                operator: op.clone(),
            },
            topics: Topics::for_network(&net.network_id),
            limits: Limits::default(),
            engine_arc: Arc::new(Engine::new(EvidenceBundle::default())),
            pending: BTreeMap::new(),
            settled: HashMap::new(),
            late: crate::fault_proofs::SettledEvidence::default(),
            early: HashMap::new(),
            early_count: 0,
            early_bytes: 0,
            early_per_worker: HashMap::new(),
            early_order: VecDeque::new(),
            replay: ReplayCache::new(1000),
            reputation: ReputationBook::default(),
            report: VerifierReport::default(),
            ct_permits: Arc::new(tokio::sync::Semaphore::new(1)),
            ct_done,
            ct_finalizing: 0,
            last_activity: Instant::now(),
            records_in: crate::records::RecordStore::open(
                &std::env::temp_dir().join(format!("cm-records-{}", std::process::id())),
                key.key_id(),
                &net.manifest,
                256 * 1024,
                1_800_000_000,
            )
            .unwrap(),
            records_out: crate::records::RecordPublisher::new(256 * 1024),
            witness: None,
            expect: None,
            witness_tx: tokio::sync::mpsc::unbounded_channel().0,
            fault_out: crate::fault_proofs::ProofOutbox::default(),
        }
    }

    fn expect_cfg(logs: &[&str], lag: u64, idle: u64) -> crate::config::CtExpectConfig {
        crate::config::CtExpectConfig {
            logs: logs.iter().map(|l| (*l).to_owned()).collect(),
            max_lag_tiles: lag,
            max_idle_secs: idle,
        }
    }

    #[test]
    fn ct_expect_needs_logs_that_are_witnessed_and_sensible_limits() {
        let log = cybermesh_ct::mock::MockLog::build(
            "ct.example/test",
            &cybermesh_ct::mock::demo_entries(1),
        )
        .unwrap();
        let w = crate::ct_witness::WitnessSetup {
            logs: vec![log.log_info("mock-log", "http://127.0.0.1:9/")],
            poll: Duration::from_secs(60),
            publish: Duration::from_secs(300),
        };
        // Not configured: nothing to do.
        assert!(expect_setup(None, Some(&w)).unwrap().is_none());
        // Configured and witnessed (a repeated id is folded).
        let ok = expect_setup(
            Some(&expect_cfg(&["mock-log", "mock-log"], 5, 60)),
            Some(&w),
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok.logs, vec!["mock-log".to_owned()]);
        assert_eq!((ok.max_lag_tiles, ok.max_idle_secs), (5, 60));
        // Each way to be wrong is refused, and says why.
        for (cfg, witness, what) in [
            (expect_cfg(&[], 5, 60), Some(&w), "at least one"),
            (expect_cfg(&["mock-log"], 0, 60), Some(&w), "at least 1"),
            (expect_cfg(&["mock-log"], 5, 0), Some(&w), "at least 1"),
            (
                expect_cfg(&["other-log"], 5, 60),
                Some(&w),
                "not in [ct_witness]",
            ),
            (
                expect_cfg(&["mock-log"], 5, 60),
                None,
                "not in [ct_witness]",
            ),
        ] {
            let e = expect_setup(Some(&cfg), witness).unwrap_err().to_string();
            assert!(e.contains("ct_expect") && e.contains(what), "{what}: {e}");
        }
        let many: Vec<String> = (0..=crate::ct_witness::MAX_WITNESSED_LOGS)
            .map(|i| format!("log-{i}"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(expect_setup(Some(&expect_cfg(&many, 5, 60)), Some(&w)).is_err());
    }

    fn key(i: u32) -> TaskKey {
        (format!("{i:032x}"), 0, Digest::of(&i.to_be_bytes()))
    }

    #[test]
    fn early_results_are_bounded_per_worker_and_in_bytes() {
        let mut v = verifier();
        let w1 = SecretKey::from_seed(&[1; 32]).key_id();
        let w2 = SecretKey::from_seed(&[2; 32]).key_id();
        // One worker cannot take more than its share, whatever task ids it invents.
        for i in 0..100 {
            v.buffer_early(key(i), w1.clone(), Digest::of(&[1]), None, b"x");
        }
        assert_eq!(v.early_count, MAX_EARLY_PER_WORKER);
        assert_eq!(v.report.results_dropped, 100 - MAX_EARLY_PER_WORKER as u64);
        // A byte budget bounds memory regardless of how many workers send.
        let big = vec![0u8; MAX_EARLY_BYTES / 2 + 1];
        v.buffer_early(key(1000), w2.clone(), Digest::of(&[2]), None, &big);
        v.buffer_early(key(1001), w2.clone(), Digest::of(&[3]), None, &big);
        assert!(v.early_bytes <= MAX_EARLY_BYTES);
        assert_eq!(v.early_per_worker.get(&w2), Some(&1));
        // Draining releases the budget.
        let drained = v.early.remove(&key(1000)).unwrap();
        for e in &drained {
            v.release_early_budget(e);
        }
        assert_eq!(v.early_per_worker.get(&w2), None);
        assert_eq!(v.early_count, MAX_EARLY_PER_WORKER);
    }

    #[test]
    fn a_late_contradicting_result_is_proven_and_published_for_the_coordinator() {
        use cybermesh_protocol::testkit::sign_bytes;
        use cybermesh_protocol::{ManualClock, PROTOCOL_VERSION, ResourceUsage, TaskResult};
        use cybermesh_verifier::fault_proof::{Check, check_fault_proof, verify_fault_proof};

        const NOW: u64 = 1_800_000_000;
        let net = TestNetwork::new(&[("org-a", 1), ("org-b", 1), ("org-c", 1)], NOW);
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(NOW + 10);
        let mut v = verifier_on(&net, Arc::new(clock.clone()));
        v.s.state_dir = dir.path().to_path_buf();
        let task = net.task(
            &["mailservice.example.com", "examplebank-login.example.net"],
            &[0, 1, 2],
            engine_spec(),
            v.s.engine.evidence().pins.clone(),
            NOW,
        );
        let task_bytes = sign_bytes(payload_type::TASK, &task, &net.issuer);
        let (key, _, verifier) = v.parse_task(&task_bytes, NOW + 1).unwrap();
        v.pending.insert(
            key.clone(),
            Pending {
                verifier: verifier.unwrap(),
                deadline: Instant::now(),
                evidence: crate::fault_proofs::Evidence::new(task_bytes.clone()),
                accepted: BTreeMap::new(),
            },
        );
        let honest = v.s.engine.assess_task(&task).unwrap();
        let result = |nonce: u8, tweak: bool| {
            let mut r = TaskResult {
                v: PROTOCOL_VERSION,
                network_id: net.network_id.clone(),
                task_id: task.task_id.clone(),
                attempt: task.attempt,
                task_digest: key.2,
                input_digest: task.input_digest().unwrap(),
                worker: net.worker_id(0),
                operator: net.workers[0].operator.clone(),
                engine: engine_spec(),
                evidence: task.evidence.clone(),
                assessments: honest.clone(),
                completed_at: NOW + 2,
                nonce: format!("{nonce:032x}"),
                usage: ResourceUsage::default(),
            };
            if tweak {
                r.assessments[0].risk_score_bp =
                    r.assessments[0].risk_score_bp.wrapping_add(1) % 10_000;
            }
            let bytes = sign_bytes(payload_type::RESULT, &r, &net.workers[0].key);
            let meta = parse_result(&bytes, &net.manifest, NOW + 10, &Limits::default()).unwrap();
            (bytes, meta)
        };
        // The worker's answer is accepted, and the task settles.
        let (bytes, meta) = result(1, false);
        let outcome = v
            .submit(
                &key,
                &bytes,
                (&meta.worker, meta.payload_digest, meta.claims),
                NOW + 10,
            )
            .unwrap();
        assert!(matches!(outcome, SubmitOutcome::Accepted), "{outcome:?}");
        v.settle(&key);
        assert!(v.settled.contains_key(&key));
        assert!(v.report.late_faults.is_empty() && v.fault_out.is_idle());
        // The same answer signed again (a new nonce) proves nothing.
        let (resent, m) = result(2, false);
        v.on_late_result(&key, &m, &resent);
        assert!(v.report.late_faults.is_empty() && v.fault_out.is_idle());
        // A different answer proves equivocation: quarantine, and a proof to publish.
        let (other, m) = result(3, true);
        v.on_late_result(&key, &m, &other);
        assert_eq!(v.report.late_faults.len(), 1);
        let fault = v.report.late_faults[0].clone();
        assert_eq!(fault.kind, cybermesh_verifier::FaultKind::Equivocation);
        assert_eq!(fault.evidence, vec![meta.payload_digest, m.payload_digest]);
        assert!(v.reputation.is_quarantined(&meta.worker));
        // Once per worker and task.
        let (again, m) = result(4, true);
        v.on_late_result(&key, &m, &again);
        assert_eq!(v.report.late_faults.len(), 1);
        // The published proof is one the coordinator confirms from the signatures alone.
        let queued = v.fault_out.queued();
        assert_eq!(queued.len(), 1);
        let proof = verify_fault_proof(&queued[0], &net.manifest, NOW + 11, &Limits::default())
            .unwrap()
            .message;
        assert_eq!(proof.reporter, v.id.key);
        let check = check_fault_proof(
            &proof,
            &net.manifest,
            None,
            None,
            &Limits::default(),
            NOW + 12,
        );
        assert!(matches!(check, Check::Confirmed(_)), "{check:?}");
    }
}
