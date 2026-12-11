//! Combined adversarial runs (`docs/trust-fabric/evidence-pad-consumption.md`, Unit C).
//!
//! Two parties hold real pools on disk and run the real protocol code. A schedule, random or
//! written out, mixes protocol steps with crashes, backups, restores of the pool files, witness
//! faults, and a network that drops, duplicates, reorders, replays, reflects, tampers with and
//! partitions messages. After every action an oracle checks the primary invariant: **no party uses
//! a position of a pool twice** (from the spend log, across restarts and restores), and that no
//! application data is accepted that was not sent, or accepted twice. At the end of a run the
//! network is healed and the pair is asked to recover; the outcome is recorded as recovered or
//! refused (fail closed).
//!
//! Two control modes break the assumptions on purpose (unwitnessed pools, and a witness restored
//! together with its pool), and the oracle must find the reuse there: that shows it can see one.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::spend_log;
use super::tests::{IR_AUTH, IR_ENC, IT, RI_AUTH, RI_ENC, fixture};
use super::*;
use crate::SyncRequest;
use cybermesh_entropy::{FileWitness, PoolId, Provenance, Witnessing};

const ENC: usize = 1 << 16;
const AUTH: usize = 1 << 14;
/// Catch-up bounds of the witnessed endpoints.
const BOUNDS: CatchUp = CatchUp {
    max_step: 1 << 12,
    budget: 1 << 14,
};
/// The resync policy: the whole pool, so the policy itself never refuses in these runs.
const MAX_BURN: u64 = 1 << 20;
const I: usize = 0;
const R: usize = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The supported configuration: every pool witnessed, the witness never rolled back.
    Witnessed,
    /// As `Witnessed`, and witness records are also deleted, corrupted or rolled back on their own.
    WitnessFaults,
    /// Control: a restore also restores the witness records (outside the supported assumptions).
    WitnessRestoredWithPool,
    /// Control: unwitnessed pools, through the test-only constructor.
    Unwitnessed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Request,
    Response,
    Hello,
    Reply,
    Finished,
    Record,
}

const KINDS: [Kind; 6] = [
    Kind::Request,
    Kind::Response,
    Kind::Hello,
    Kind::Reply,
    Kind::Finished,
    Kind::Record,
];

#[derive(Debug, Clone)]
struct Msg {
    to: usize,
    kind: Kind,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
enum Act {
    /// The party's next step: open its pools, ask for a sync, start a handshake, or send data.
    Step(usize),
    /// Deliver an in-flight message, chosen by index (so out of order).
    Deliver(usize),
    Drop(usize),
    Dup(usize),
    /// Inject a message from the history of everything sent; `true` reflects it to its sender.
    Replay(usize, bool),
    /// Deliver a copy of an in-flight message with one bit flipped.
    Tamper(usize, usize, u8),
    /// Deliver a copy of an in-flight message as another kind of message.
    Confuse(usize, usize),
    Crash(usize),
    Backup(usize),
    /// Crash, restore the pool files from a backup, and reopen.
    Restore(usize, usize),
    /// Toggle: everything the party sends is lost.
    Partition(usize),
    /// Give up a handshake, or leave a session, keeping the endpoint.
    Abandon(usize),
    Close(usize),
    /// Only in `Mode::WitnessFaults`: delete, corrupt or roll back a witness record, then reopen.
    WitnessFault(usize, usize),
    /// Heal the network for a moment and let the pair sync and handshake (`World::recover`), so
    /// that later actions also hit established sessions.
    Heal,
}

enum St {
    Down,
    Idle(Endpoint),
    Init(Initiator),
    Resp(Responder),
    Sess(Session),
    /// The pools refused to open and will keep refusing: the party is stopped (fail closed).
    Dead,
}

type Files = Vec<(PathBuf, Vec<u8>)>;

struct Party {
    role: Role,
    dir: tempfile::TempDir,
    wdir: tempfile::TempDir,
    send_lease: u64,
    st: St,
    request: Option<SyncRequest>,
    backups: Vec<(Files, Files)>,
    sent: u64,
    faulted: bool,
    /// Steps taken while waiting for the peer in a handshake: the third gives it up.
    waited: u8,
}

/// The four pool tags of a party in the order send encryption, send authentication, receive
/// encryption, receive authentication.
fn tags(role: Role) -> [u8; 4] {
    match role {
        Role::Initiator => [IR_ENC, IR_AUTH, RI_ENC, RI_AUTH],
        Role::Responder => [RI_ENC, RI_AUTH, IR_ENC, IR_AUTH],
    }
}

fn files(dir: &Path) -> Files {
    let mut v: Files = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| {
            let b = std::fs::read(&p).unwrap();
            (p, b)
        })
        .collect();
    v.sort();
    v
}

fn put(saved: &Files) {
    for (p, b) in saved {
        std::fs::write(p, b).unwrap();
    }
}

impl Party {
    fn new(role: Role, mode: Mode, send_lease: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let wdir = tempfile::tempdir().unwrap();
        let w = FileWitness::open_on_pool_file_system(wdir.path()).unwrap();
        for (i, t) in tags(role).into_iter().enumerate() {
            let lease = if i < 2 { send_lease } else { 1 };
            let (purpose, n) = if t == IR_ENC || t == RI_ENC {
                (Purpose::Encryption, ENC)
            } else {
                (Purpose::SlottedAuthentication, AUTH)
            };
            let witnessing = if mode == Mode::Unwitnessed {
                Witnessing::Unwitnessed
            } else {
                Witnessing::Witnessed { witness: &w, lease }
            };
            Pool::create(
                dir.path(),
                PoolId([t; 16]),
                purpose,
                Provenance::ProvisionedShared,
                &fixture(t, n),
                witnessing,
            )
            .unwrap();
        }
        Self {
            role,
            dir,
            wdir,
            send_lease,
            st: St::Down,
            request: None,
            backups: Vec::new(),
            sent: 0,
            faulted: false,
            waited: 0,
        }
    }

    fn open(&self, mode: Mode) -> Result<Endpoint, TransportError> {
        let w = FileWitness::open_on_pool_file_system(self.wdir.path()).unwrap();
        let t = tags(self.role);
        let pool = |i: usize| -> Result<Pool, TransportError> {
            let lease = if i < 2 { self.send_lease } else { 1 };
            let witnessing = if mode == Mode::Unwitnessed {
                Witnessing::Unwitnessed
            } else {
                Witnessing::Witnessed { witness: &w, lease }
            };
            Ok(Pool::open(self.dir.path(), PoolId([t[i]; 16]), witnessing)?)
        };
        let (a, b, c, d) = (pool(0)?, pool(1)?, pool(2)?, pool(3)?);
        if mode == Mode::Unwitnessed {
            Endpoint::new_unwitnessed(IT, self.role, a, b, c, d, CatchUp::NONE)
        } else {
            Endpoint::new(IT, self.role, a, b, c, d, BOUNDS)
        }
    }

    /// The cursor of one pool as recorded on disk, read without opening it.
    fn recorded(&self, tag: u8) -> u64 {
        Pool::recorded_stats(self.dir.path(), PoolId([tag; 16]))
            .unwrap()
            .consumed
    }

    fn cursors(&self) -> [u64; 4] {
        tags(self.role).map(|t| self.recorded(t))
    }

    /// Every byte of the party's pool and witness files.
    fn disk(&self) -> (Files, Files) {
        (files(self.dir.path()), files(self.wdir.path()))
    }
}

/// What happened in one run.
#[derive(Debug, Default, Clone)]
struct Report {
    actions: u64,
    opens: u64,
    restores: u64,
    crashes: u64,
    faults: u64,
    syncs: u64,
    sessions: u64,
    accepted: u64,
    refusals: BTreeMap<String, u64>,
    recovered: bool,
    refused_at_end: bool,
}

impl Report {
    fn add(&mut self, o: &Report) {
        self.actions += o.actions;
        self.opens += o.opens;
        self.restores += o.restores;
        self.crashes += o.crashes;
        self.faults += o.faults;
        self.syncs += o.syncs;
        self.sessions += o.sessions;
        self.accepted += o.accepted;
        for (k, v) in &o.refusals {
            *self.refusals.entry(k.clone()).or_default() += v;
        }
    }
}

struct World {
    mode: Mode,
    parties: [Party; 2],
    inflight: Vec<Msg>,
    history: Vec<Msg>,
    blocked: [bool; 2],
    /// Every position each party has used, per pool: start -> end.
    used: BTreeMap<(u8, [u8; 16]), BTreeMap<u64, u64>>,
    sealed: BTreeSet<(u8, u64)>,
    accepted: BTreeSet<(u8, u64)>,
    report: Report,
    trace: Vec<String>,
    /// Keep the endpoint after an injected failure, as after any refusal, instead of dropping it as a
    /// crash would.
    keep_injected: bool,
}

type Check = Result<(), String>;

impl World {
    fn new(mode: Mode, send_lease: u64) -> Self {
        Self {
            mode,
            parties: [
                Party::new(Role::Initiator, mode, send_lease),
                Party::new(Role::Responder, mode, send_lease),
            ],
            inflight: Vec::new(),
            history: Vec::new(),
            blocked: [false; 2],
            used: BTreeMap::new(),
            sealed: BTreeSet::new(),
            accepted: BTreeSet::new(),
            report: Report::default(),
            trace: Vec::new(),
            keep_injected: false,
        }
    }

    fn send(&mut self, from: usize, kind: Kind, bytes: Vec<u8>) {
        let m = Msg {
            to: 1 - from,
            kind,
            bytes,
        };
        self.history.push(m.clone());
        if !self.blocked[from] {
            self.inflight.push(m);
            if self.inflight.len() > 32 {
                self.inflight.remove(0);
            }
        }
    }

    fn refused(&mut self, e: &TransportError) {
        let name = format!("{e:?}");
        let name = name
            .split(['(', ' ', '{'])
            .next()
            .unwrap_or_default()
            .to_owned();
        *self.report.refusals.entry(name).or_default() += 1;
    }

    /// A refused handshake step hands its endpoint back, unsynced, and the party keeps it: nothing
    /// is reopened. An injected crash (a test hook) drops it, as a real crash would, unless
    /// `keep_injected` is set.
    fn refused_step(&mut self, p: usize, e: HandshakeError) -> Result<St, String> {
        self.refused(e.error());
        let (error, ep) = e.into_parts();
        if !self.keep_injected && matches!(error, TransportError::BadEndpoint("injected crash")) {
            return Ok(St::Down);
        }
        if ep.is_synced() {
            return Err(format!(
                "party {p}: a refused handshake step gave back a synced endpoint ({error})"
            ));
        }
        Ok(St::Idle(ep))
    }

    /// The oracle on the spend log: no party uses a position of a pool twice.
    fn absorb(&mut self) -> Check {
        for u in spend_log::take() {
            let set = self.used.entry((u.party, u.pool.0)).or_default();
            let (s, e) = (u.at, u.at + u.len);
            if let Some((&ps, &pe)) = set.range(..e).next_back()
                && pe > s
            {
                return Err(format!(
                    "REUSE: party {} used [{s}, {e}) of pool {} again (earlier use [{ps}, {pe}))",
                    u.party, u.pool.0[0]
                ));
            }
            set.insert(s, e);
        }
        Ok(())
    }

    /// Between honest parties a receiver's copy is never ahead of the sender's pool. Checked only
    /// in the supported modes; a restore is always followed at once by the reopen that burns.
    fn receivers_not_ahead(&self) -> Check {
        if !matches!(self.mode, Mode::Witnessed | Mode::WitnessFaults) {
            return Ok(());
        }
        for (s, r, ts) in [(I, R, [IR_ENC, IR_AUTH]), (R, I, [RI_ENC, RI_AUTH])] {
            for t in ts {
                let (cs, cr) = (self.parties[s].recorded(t), self.parties[r].recorded(t));
                if cr > cs {
                    return Err(format!(
                        "receiver {r} is ahead in pool {t}: {cr} > sender's {cs}"
                    ));
                }
            }
        }
        Ok(())
    }

    fn on_data(&mut self, me: usize, d: &[u8]) -> Check {
        if d.len() < 9 {
            return Err("accepted data that was never sealed (too short)".into());
        }
        let sender = d[0];
        let n = u64::from_be_bytes(d[1..9].try_into().unwrap());
        if usize::from(sender) != 1 - me {
            return Err(format!("party {me} accepted data from party {sender}"));
        }
        if !self.sealed.contains(&(sender, n)) {
            return Err(format!(
                "party {me} accepted data {n} that was never sealed"
            ));
        }
        if !self.accepted.insert((sender, n)) {
            return Err(format!("party {me} accepted data {n} twice"));
        }
        self.report.accepted += 1;
        Ok(())
    }

    /// Open party `p`'s pools. A failure is expected only after a witness fault, or in the
    /// unwitnessed control; then the party is stopped for good.
    fn open(&mut self, p: usize) -> Result<St, String> {
        spend_log::act_as(p as u8);
        match self.parties[p].open(self.mode) {
            Ok(ep) => {
                self.report.opens += 1;
                Ok(St::Idle(ep))
            }
            // Only a witness error is the expected refusal after a fault; anything else is a bug.
            Err(e)
                if self.parties[p].faulted
                    && matches!(
                        e,
                        TransportError::Entropy(
                            EntropyError::Witness(_) | EntropyError::WitnessBehind
                        )
                    ) =>
            {
                self.refused(&e);
                Ok(St::Dead)
            }
            Err(e) => Err(format!("party {p} could not open its pools: {e}")),
        }
    }

    fn crash(&mut self, p: usize) {
        if !matches!(self.parties[p].st, St::Dead) {
            self.parties[p].st = St::Down;
        }
        self.parties[p].request = None;
        self.report.crashes += 1;
    }

    fn step(&mut self, p: usize) -> Check {
        spend_log::act_as(p as u8);
        let st = std::mem::replace(&mut self.parties[p].st, St::Down);
        let st = match st {
            St::Down => self.open(p)?,
            St::Idle(ep) if !ep.is_synced() => {
                let req = match self.parties[p].request.take() {
                    Some(r) => r,
                    None => ep.sync_request().map_err(|e| e.to_string())?,
                };
                self.send(p, Kind::Request, req.to_bytes());
                self.parties[p].request = Some(req);
                St::Idle(ep)
            }
            St::Idle(ep) if self.parties[p].role == Role::Initiator => match Initiator::start(ep) {
                Ok((ini, hello)) => {
                    self.send(p, Kind::Hello, hello);
                    St::Init(ini)
                }
                Err(e) => self.refused_step(p, e)?,
            },
            St::Sess(mut s) => {
                let n = self.parties[p].sent;
                self.parties[p].sent += 1;
                let mut d = vec![p as u8];
                d.extend_from_slice(&n.to_be_bytes());
                d.extend(std::iter::repeat_n(0x5a, (n % 41) as usize));
                match s.seal(&d) {
                    Ok(rec) => {
                        self.sealed.insert((p as u8, n));
                        self.send(p, Kind::Record, rec);
                        St::Sess(s)
                    }
                    Err(e) => {
                        self.refused(&e);
                        St::Idle(s.into_endpoint())
                    }
                }
            }
            St::Init(i) if self.parties[p].waited >= 2 => St::Idle(i.abandon()),
            St::Resp(r) if self.parties[p].waited >= 2 => St::Idle(r.abandon()),
            st @ (St::Init(_) | St::Resp(_)) => {
                self.parties[p].waited += 1;
                st
            }
            other => other,
        };
        if !matches!(st, St::Init(_) | St::Resp(_)) {
            self.parties[p].waited = 0;
        }
        self.parties[p].st = st;
        Ok(())
    }

    fn deliver(&mut self, m: Msg) -> Check {
        let p = m.to;
        spend_log::act_as(p as u8);
        let st = std::mem::replace(&mut self.parties[p].st, St::Down);
        let role = self.parties[p].role;
        let st = match (m.kind, st) {
            (Kind::Request, St::Idle(ep)) => {
                match ep.sync_response(&m.bytes) {
                    Ok(r) => self.send(p, Kind::Response, r),
                    Err(e) => self.refused(&e),
                }
                St::Idle(ep)
            }
            (Kind::Response, St::Idle(ep)) => {
                if let Some(mut req) = self.parties[p].request.take() {
                    let before = self.parties[p].disk();
                    match ep.resync(&m.bytes, &mut req, MAX_BURN) {
                        Ok(_) => self.report.syncs += 1,
                        Err(e) => {
                            self.refused(&e);
                            if self.parties[p].disk() != before {
                                return Err(format!(
                                    "a refused resync changed party {p}'s pool or witness files"
                                ));
                            }
                            self.parties[p].request = Some(req);
                        }
                    }
                }
                St::Idle(ep)
            }
            (Kind::Hello, St::Idle(ep)) if role == Role::Responder => {
                match Responder::accept(ep, &m.bytes) {
                    Ok((res, reply)) => {
                        self.send(p, Kind::Reply, reply);
                        St::Resp(res)
                    }
                    Err(e) => self.refused_step(p, e)?,
                }
            }
            (Kind::Reply, St::Init(ini)) => match ini.finish(&m.bytes) {
                Ok((s, fin)) => {
                    self.send(p, Kind::Finished, fin);
                    self.report.sessions += 1;
                    St::Sess(s)
                }
                Err(e) => self.refused_step(p, e)?,
            },
            (Kind::Finished, St::Resp(res)) => match res.finish(&m.bytes) {
                Ok(s) => St::Sess(s),
                Err(e) => self.refused_step(p, e)?,
            },
            (Kind::Record, St::Sess(mut s)) => match s.open(&m.bytes) {
                Ok(Opened::Data(d)) => {
                    self.parties[p].st = St::Sess(s);
                    return self.on_data(p, &d);
                }
                Ok(Opened::Closed) => St::Sess(s),
                Err(e) => {
                    self.refused(&e);
                    St::Idle(s.into_endpoint())
                }
            },
            // Nobody is there to take it, or it does not fit the party's state: lost.
            (_, st) => st,
        };
        self.parties[p].st = st;
        Ok(())
    }

    fn restore(&mut self, p: usize, k: usize) -> Check {
        if self.parties[p].backups.is_empty() || matches!(self.parties[p].st, St::Dead) {
            return Ok(());
        }
        self.crash(p);
        let (pools, witness) = &self.parties[p].backups[k % self.parties[p].backups.len()];
        put(pools);
        if self.mode == Mode::WitnessRestoredWithPool {
            put(witness);
        }
        self.report.restores += 1;
        self.parties[p].st = self.open(p)?;
        Ok(())
    }

    fn witness_fault(&mut self, p: usize, f: usize) -> Check {
        if self.mode != Mode::WitnessFaults || matches!(self.parties[p].st, St::Dead) {
            return Ok(());
        }
        let t = tags(self.parties[p].role)[(f / 3) % 4];
        let record = self.parties[p]
            .wdir
            .path()
            .join(format!("{}.floor", hex_id(t)));
        let fatal = match f % 3 {
            0 => {
                std::fs::remove_file(&record).unwrap();
                true
            }
            1 => {
                std::fs::write(&record, [0xab; 64]).unwrap();
                true
            }
            _ => {
                let Some((_, witness)) = self.parties[p].backups.first() else {
                    return Ok(());
                };
                // Roll the witness records back on their own; the pools stay as they are.
                put(witness);
                false
            }
        };
        self.crash(p);
        self.parties[p].faulted = true;
        self.report.faults += 1;
        self.parties[p].st = self.open(p)?;
        if fatal && !matches!(self.parties[p].st, St::Dead) {
            return Err(format!(
                "party {p} opened with a missing or corrupt witness record"
            ));
        }
        Ok(())
    }

    fn act(&mut self, a: Act) -> Check {
        self.report.actions += 1;
        let pick = |v: &Vec<Msg>, k: usize| (!v.is_empty()).then(|| k % v.len());
        match a {
            Act::Step(p) => self.step(p)?,
            Act::Deliver(k) => {
                if let Some(k) = pick(&self.inflight, k) {
                    let m = self.inflight.remove(k);
                    self.deliver(m)?;
                }
            }
            Act::Drop(k) => {
                if let Some(k) = pick(&self.inflight, k) {
                    self.inflight.remove(k);
                }
            }
            Act::Dup(k) => {
                if let Some(k) = pick(&self.inflight, k) {
                    let m = self.inflight[k].clone();
                    self.inflight.push(m);
                }
            }
            Act::Replay(k, reflect) => {
                if let Some(k) = pick(&self.history, k) {
                    let mut m = self.history[k].clone();
                    if reflect {
                        m.to = 1 - m.to;
                    }
                    self.deliver(m)?;
                }
            }
            Act::Tamper(k, at, bit) => {
                if let Some(k) = pick(&self.inflight, k) {
                    let mut m = self.inflight[k].clone();
                    let n = m.bytes.len();
                    m.bytes[at % n] ^= 1 << (bit % 8);
                    self.deliver(m)?;
                }
            }
            Act::Confuse(k, kind) => {
                if let Some(k) = pick(&self.inflight, k) {
                    let mut m = self.inflight[k].clone();
                    m.kind = KINDS[kind % KINDS.len()];
                    self.deliver(m)?;
                }
            }
            Act::Crash(p) => self.crash(p),
            Act::Backup(p) => {
                let b = (
                    files(self.parties[p].dir.path()),
                    files(self.parties[p].wdir.path()),
                );
                self.parties[p].backups.push(b);
            }
            Act::Restore(p, k) => self.restore(p, k)?,
            Act::Partition(p) => self.blocked[p] = !self.blocked[p],
            Act::Abandon(p) => {
                let st = std::mem::replace(&mut self.parties[p].st, St::Down);
                self.parties[p].st = match st {
                    St::Init(i) => St::Idle(i.abandon()),
                    St::Resp(r) => St::Idle(r.abandon()),
                    St::Sess(s) => St::Idle(s.into_endpoint()),
                    other => other,
                };
            }
            Act::Close(p) => {
                spend_log::act_as(p as u8);
                let st = std::mem::replace(&mut self.parties[p].st, St::Down);
                self.parties[p].st = match st {
                    St::Sess(mut s) => match s.close() {
                        Ok(rec) => {
                            self.send(p, Kind::Record, rec);
                            St::Sess(s)
                        }
                        Err(e) => {
                            self.refused(&e);
                            St::Idle(s.into_endpoint())
                        }
                    },
                    other => other,
                };
            }
            Act::WitnessFault(p, f) => self.witness_fault(p, f)?,
            Act::Heal => self.recover()?,
        }
        self.absorb()?;
        self.receivers_not_ahead()
    }

    /// Heal the network and ask the pair to recover: both open (or keep) an endpoint, each asks
    /// the other for a sync, then a handshake and one record each way. A party that cannot open
    /// its pools makes the outcome a refusal.
    fn recover(&mut self) -> Check {
        self.report.recovered = false;
        self.report.refused_at_end = false;
        self.blocked = [false; 2];
        self.inflight.clear();
        for p in [I, R] {
            let st = std::mem::replace(&mut self.parties[p].st, St::Down);
            let st = match st {
                St::Down => self.open(p)?,
                St::Init(i) => St::Idle(i.abandon()),
                St::Resp(r) => St::Idle(r.abandon()),
                St::Sess(s) => St::Idle(s.into_endpoint()),
                other => other,
            };
            if matches!(st, St::Dead) {
                // Still refused: a stopped party stays stopped.
                self.parties[p].st = St::Down;
                if !matches!(self.open(p)?, St::Dead) {
                    return Err(format!("party {p} reopened after a fatal witness fault"));
                }
                self.parties[p].st = St::Dead;
                self.report.refused_at_end = true;
                return self.absorb();
            }
            self.parties[p].st = st;
            self.parties[p].request = None;
        }
        let fail = |what: &str, e: TransportError| format!("recovery failed at {what}: {e}");
        for (a, b) in [(I, R), (R, I)] {
            let (St::Idle(ea), St::Idle(eb)) = (&self.parties[a].st, &self.parties[b].st) else {
                unreachable!()
            };
            spend_log::act_as(a as u8);
            let mut req = ea.sync_request().map_err(|e| fail("request", e))?;
            spend_log::act_as(b as u8);
            let resp = eb
                .sync_response(&req.to_bytes())
                .map_err(|e| fail("response", e))?;
            spend_log::act_as(a as u8);
            ea.resync(&resp, &mut req, MAX_BURN)
                .map_err(|e| fail("resync", e))?;
        }
        self.absorb()?;
        let take = |w: &mut Self, p: usize| match std::mem::replace(&mut w.parties[p].st, St::Down)
        {
            St::Idle(ep) => ep,
            _ => unreachable!(),
        };
        let (ei, er) = (take(self, I), take(self, R));
        spend_log::act_as(I as u8);
        let (ini, hello) = Initiator::start(ei).map_err(|e| fail("start", e.into()))?;
        spend_log::act_as(R as u8);
        let (res, reply) = Responder::accept(er, &hello).map_err(|e| fail("accept", e.into()))?;
        spend_log::act_as(I as u8);
        let (mut si, fin) = ini.finish(&reply).map_err(|e| fail("finish", e.into()))?;
        spend_log::act_as(R as u8);
        let mut sr = res.finish(&fin).map_err(|e| fail("finish", e.into()))?;
        self.report.sessions += 1;
        // One record each way.
        for (from, to) in [(I, R), (R, I)] {
            let n = self.parties[from].sent;
            self.parties[from].sent += 1;
            let mut d = vec![from as u8];
            d.extend_from_slice(&n.to_be_bytes());
            spend_log::act_as(from as u8);
            let (s_from, s_to) = if from == I {
                (&mut si, &mut sr)
            } else {
                (&mut sr, &mut si)
            };
            let rec = s_from.seal(&d).map_err(|e| fail("seal", e))?;
            self.sealed.insert((from as u8, n));
            spend_log::act_as(to as u8);
            match s_to.open(&rec).map_err(|e| fail("open", e))? {
                Opened::Data(got) => self.on_data(to, &got)?,
                Opened::Closed => return Err("recovery: a data record opened as a close".into()),
            }
        }
        self.parties[I].st = St::Sess(si);
        self.parties[R].st = St::Sess(sr);
        self.report.recovered = true;
        self.absorb()
    }
}

fn hex_id(tag: u8) -> String {
    [tag; 16].iter().map(|b| format!("{b:02x}")).collect()
}

/// splitmix64: a deterministic schedule per seed. Not secret randomness.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> usize {
        (self.next() % n) as usize
    }
}

fn random_act(rng: &mut Rng, mode: Mode) -> Act {
    let faults = u64::from(mode == Mode::WitnessFaults);
    let weights: [(u64, u8); 15] = [
        (34, 0),
        (34, 1),
        (3, 2),
        (2, 3),
        (3, 4),
        (2, 5),
        (1, 6),
        (2, 7),
        (2, 8),
        (2, 9),
        (1, 10),
        (1, 11),
        (1, 12),
        (faults, 13),
        (2, 14),
    ];
    let total: u64 = weights.iter().map(|w| w.0).sum();
    let mut x = rng.next() % total;
    let mut which = 0;
    for (w, a) in weights {
        if x < w {
            which = a;
            break;
        }
        x -= w;
    }
    let p = rng.below(2);
    let k = rng.below(1 << 16);
    match which {
        0 => Act::Step(p),
        // Mostly the oldest message first: the network reorders, but not always.
        1 => Act::Deliver(if rng.below(4) == 0 { k } else { 0 }),
        2 => Act::Drop(k),
        3 => Act::Dup(k),
        4 => Act::Replay(k, rng.below(4) == 0),
        5 => Act::Tamper(k, rng.below(1 << 16), rng.below(8) as u8),
        6 => Act::Confuse(k, rng.below(6)),
        7 => Act::Crash(p),
        8 => Act::Backup(p),
        9 => Act::Restore(p, k),
        10 => Act::Partition(p),
        11 => Act::Abandon(p),
        12 => Act::Close(p),
        13 => Act::WitnessFault(p, k),
        _ => Act::Heal,
    }
}

const LEASES: [u64; 5] = [1, 8, 64, 100, 1024];

/// One random run. `Err` carries the violation and the tail of the schedule.
fn run(mode: Mode, seed: u64, actions: usize) -> Result<Report, String> {
    let mut rng = Rng(seed ^ 0x00c0_ffee);
    let mut w = World::new(mode, LEASES[(seed % 5) as usize]);
    let mut trace = Vec::new();
    let mut out = Ok(());
    for _ in 0..actions {
        let a = random_act(&mut rng, mode);
        trace.push(format!("{a:?}"));
        out = w.act(a);
        if out.is_err() {
            break;
        }
    }
    if out.is_ok() {
        trace.push("recover".into());
        out = w.recover();
    }
    spend_log::stop();
    w.trace = trace;
    match out {
        Ok(()) => Ok(w.report),
        Err(e) => {
            let tail = w.trace.len().saturating_sub(12);
            Err(format!(
                "{mode:?} seed {seed}: {e}\n  last actions: {}",
                w.trace[tail..].join(", ")
            ))
        }
    }
}

fn runs() -> u64 {
    std::env::var("CM_ADVERSARY_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12)
}

fn actions() -> usize {
    std::env::var("CM_ADVERSARY_ACTIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(160)
}

#[test]
fn random_runs_on_witnessed_pools_never_reuse_material_and_always_recover() {
    let mut total = Report::default();
    for seed in 0..runs() {
        let r = run(Mode::Witnessed, seed, actions()).unwrap_or_else(|e| panic!("{e}"));
        assert!(r.recovered, "seed {seed} did not recover");
        total.add(&r);
    }
    assert!(total.restores > 0 && total.crashes > 0 && total.accepted > 0);
    eprintln!("witnessed: {} runs, {total:?}", runs());
}

#[test]
fn random_runs_with_witness_faults_fail_closed_and_never_reuse_material() {
    let (mut total, mut refused, mut recovered) = (Report::default(), 0, 0);
    for seed in 0..runs() {
        let r = run(Mode::WitnessFaults, seed, actions()).unwrap_or_else(|e| panic!("{e}"));
        assert!(r.recovered != r.refused_at_end, "seed {seed}: no outcome");
        refused += u64::from(r.refused_at_end);
        recovered += u64::from(r.recovered);
        total.add(&r);
    }
    assert!(total.faults > 0 && refused > 0, "no fault took effect");
    eprintln!(
        "witness faults: {} runs, {refused} refused, {recovered} recovered, {total:?}",
        runs()
    );
}

/// The controls: with the assumptions broken on purpose the oracle must see the reuse.
fn control(mode: Mode) -> (u64, Vec<String>) {
    let mut found = Vec::new();
    for seed in 0..runs() {
        if let Err(e) = run(mode, seed, actions()) {
            found.push(e);
        }
    }
    let reuse = found.iter().filter(|e| e.contains("REUSE")).count() as u64;
    (reuse, found)
}

#[test]
fn the_oracle_sees_the_reuse_on_unwitnessed_pools() {
    let (reuse, all) = control(Mode::Unwitnessed);
    assert!(reuse > 0, "no reuse found in {} runs: {all:?}", runs());
    eprintln!("unwitnessed control: reuse in {reuse} of {} runs", runs());
}

#[test]
fn the_oracle_sees_the_reuse_when_the_witness_is_restored_with_its_pool() {
    let (reuse, all) = control(Mode::WitnessRestoredWithPool);
    assert!(reuse > 0, "no reuse found in {} runs: {all:?}", runs());
    eprintln!(
        "witness-restored-with-pool control: reuse in {reuse} of {} runs",
        runs()
    );
}

// Written-out scenarios (Unit C). Each ends with a recovery or a refusal, and the oracle runs
// after every action.

impl World {
    fn script(&mut self, acts: &[Act]) -> Check {
        for &a in acts {
            self.act(a)?;
        }
        Ok(())
    }

    /// Both parties are in a session (after `recover`): `n` records each way, delivered in order.
    fn talk(&mut self, n: usize) -> Check {
        for _ in 0..n {
            self.script(&[Act::Step(I), Act::Deliver(0), Act::Step(R), Act::Deliver(0)])?;
        }
        Ok(())
    }
}

fn scenario(
    mode: Mode,
    lease: u64,
    body: impl FnOnce(&mut World) -> Check,
) -> Result<World, String> {
    let mut w = World::new(mode, lease);
    let out = w.recover().and_then(|()| body(&mut w));
    spend_log::stop();
    out.map(|()| w)
}

fn recovered(w: Result<World, String>) -> World {
    let w = w.unwrap_or_else(|e| panic!("{e}"));
    assert!(w.report.recovered);
    w
}

#[test]
fn a_restored_party_and_an_unchanged_peer_recover_without_reuse() {
    for lease in LEASES {
        recovered(scenario(Mode::Witnessed, lease, |w| {
            w.act(Act::Backup(I))?;
            w.talk(3)?;
            w.act(Act::Restore(I, 0))?;
            w.recover()?;
            w.talk(2)
        }));
    }
}

#[test]
fn both_parties_restored_from_different_moments_recover_without_reuse() {
    recovered(scenario(Mode::Witnessed, 64, |w| {
        w.act(Act::Backup(I))?;
        w.talk(2)?;
        w.act(Act::Backup(R))?;
        w.talk(2)?;
        w.script(&[Act::Restore(I, 0), Act::Restore(R, 0)])?;
        w.recover()?;
        w.talk(1)
    }));
}

fn both_restored_to_the_same_moment(mode: Mode) -> Result<World, String> {
    scenario(mode, 64, |w| {
        w.script(&[Act::Backup(I), Act::Backup(R)])?;
        w.talk(3)?;
        w.script(&[Act::Restore(I, 0), Act::Restore(R, 0)])?;
        w.recover()?;
        w.talk(3)
    })
}

#[test]
fn both_parties_restored_to_the_same_moment_recover_without_reuse_only_while_the_witness_is_not_restored()
 {
    recovered(both_restored_to_the_same_moment(Mode::Witnessed));
    // Outside the assumption the reuse is real, and the oracle sees it.
    for mode in [Mode::Unwitnessed, Mode::WitnessRestoredWithPool] {
        let e = both_restored_to_the_same_moment(mode).err().unwrap();
        assert!(e.contains("REUSE"), "{mode:?}: {e}");
    }
}

#[test]
fn a_restore_during_a_partition_recovers_without_reuse() {
    recovered(scenario(Mode::Witnessed, 64, |w| {
        w.act(Act::Backup(I))?;
        w.talk(1)?;
        // Cut both directions; each side keeps sending into the void.
        w.script(&[Act::Partition(I), Act::Partition(R)])?;
        w.script(&[Act::Step(I), Act::Step(I), Act::Step(R), Act::Step(I)])?;
        w.act(Act::Restore(I, 0))?;
        // The restored side asks and starts again while still cut off.
        w.script(&[Act::Step(I), Act::Step(I), Act::Step(R)])?;
        w.script(&[Act::Partition(I), Act::Partition(R)])?;
        w.recover()?;
        w.talk(1)
    }));
}

#[test]
fn an_interrupted_resync_leaves_nothing_reusable_and_the_pair_recovers() {
    for after in 0..4 {
        recovered(scenario(Mode::Witnessed, 64, |w| {
            // Records lost one way leave the responder behind; then the responder restarts.
            w.act(Act::Partition(I))?;
            w.script(&[Act::Step(I), Act::Step(I), Act::Step(I)])?;
            w.script(&[
                Act::Partition(I),
                Act::Abandon(I),
                Act::Crash(R),
                Act::Step(R),
            ])?;
            let (St::Idle(ei), St::Idle(er)) = (&w.parties[I].st, &w.parties[R].st) else {
                return Err("not idle".into());
            };
            spend_log::act_as(R as u8);
            let mut req = er.sync_request().map_err(|e| e.to_string())?;
            spend_log::act_as(I as u8);
            let resp = ei
                .sync_response(&req.to_bytes())
                .map_err(|e| e.to_string())?;
            spend_log::act_as(R as u8);
            crate::resync::crash::set(after);
            match er.resync(&resp, &mut req, MAX_BURN) {
                Err(TransportError::BadEndpoint("injected crash")) => {}
                other => return Err(format!("expected the injected crash, got {other:?}")),
            }
            w.absorb()?;
            w.act(Act::Crash(R))?;
            w.recover()?;
            w.talk(1)
        }));
    }
}

#[test]
fn an_interrupted_catch_up_leaves_nothing_reusable_and_the_pair_recovers() {
    use super::catch_up_crash::{self, Step};
    for at in [Step::AuthBurned, Step::Burned, Step::Spent] {
        recovered(scenario(Mode::Witnessed, 64, |w| {
            // A lost record leaves the responder behind; the next hello is ahead of it.
            w.act(Act::Partition(I))?;
            w.script(&[Act::Step(I), Act::Step(I)])?;
            w.script(&[Act::Partition(I), Act::Abandon(I), Act::Abandon(R)])?;
            w.act(Act::Step(I))?; // the hello
            catch_up_crash::set(at);
            w.act(Act::Deliver(0))?;
            catch_up_crash::clear();
            if !matches!(w.parties[R].st, St::Down) {
                return Err(format!("{at:?}: the crash did not stop the responder"));
            }
            w.recover()?;
            w.talk(1)
        }));
    }
}

/// A catch-up that fails part way, after material was burned or spent, with the endpoint kept as
/// after any refusal: it comes back unsynced, and the pair recovers without reuse.
#[test]
fn an_endpoint_kept_after_a_catch_up_fails_part_way_recovers_without_reuse() {
    use super::catch_up_crash::{self, Step};
    for at in [Step::AuthBurned, Step::Burned, Step::Spent] {
        recovered(scenario(Mode::Witnessed, 64, |w| {
            w.keep_injected = true;
            // A lost record leaves the responder behind; the next hello is ahead of it.
            w.act(Act::Partition(I))?;
            w.script(&[Act::Step(I), Act::Step(I)])?;
            w.script(&[Act::Partition(I), Act::Abandon(I), Act::Abandon(R)])?;
            w.act(Act::Step(I))?; // the hello
            let before = w.parties[R].cursors();
            catch_up_crash::set(at);
            w.act(Act::Deliver(0))?;
            catch_up_crash::clear();
            if !matches!(&w.parties[R].st, St::Idle(ep) if !ep.is_synced()) {
                return Err(format!(
                    "{at:?}: the responder did not keep an unsynced endpoint"
                ));
            }
            if w.parties[R].cursors() == before {
                return Err(format!(
                    "{at:?}: the failure came before anything was burned"
                ));
            }
            w.recover()?;
            w.talk(1)
        }));
    }
}

#[test]
fn duplicated_delayed_reordered_reflected_and_tampered_messages_never_cause_reuse() {
    recovered(scenario(Mode::Witnessed, 8, |w| {
        // Five records from the initiator, delivered newest first, each twice.
        for _ in 0..5 {
            w.act(Act::Step(I))?;
        }
        for k in (0..5).rev() {
            w.script(&[Act::Dup(k), Act::Deliver(k), Act::Deliver(usize::MAX)])?;
        }
        // Everything sent so far, replayed to its receiver and reflected to its sender.
        let n = w.history.len();
        for k in 0..n {
            w.script(&[Act::Replay(k, false), Act::Replay(k, true)])?;
        }
        w.recover()?;
        // A new handshake: every message tampered with once and also confused, then delivered.
        w.script(&[Act::Abandon(I), Act::Abandon(R), Act::Step(I)])?;
        for k in 0..6 {
            w.script(&[Act::Tamper(0, k * 7, k as u8), Act::Confuse(0, k)])?;
        }
        w.recover()?;
        w.talk(2)
    }));
}

#[test]
fn repeated_crashes_during_synchronisation_never_reuse_material() {
    recovered(scenario(Mode::Witnessed, 100, |w| {
        w.script(&[Act::Abandon(I), Act::Abandon(R)])?;
        for round in 0..6 {
            // The requester crashes before or after its request is answered, the responder
            // after answering, or both.
            w.script(&[Act::Crash(I), Act::Step(I), Act::Step(I)])?;
            if round % 2 == 0 {
                w.act(Act::Crash(R))?;
                w.act(Act::Step(R))?;
            }
            w.act(Act::Deliver(usize::MAX))?; // the request reaches the responder
            if round % 3 == 0 {
                w.act(Act::Crash(R))?;
            }
            if round % 2 == 1 {
                w.act(Act::Crash(I))?;
            }
            w.script(&[Act::Step(I), Act::Step(R), Act::Deliver(0)])?;
        }
        w.recover()?;
        w.talk(1)
    }));
}

#[test]
fn replaying_historical_traffic_after_restores_accepts_nothing_twice() {
    recovered(scenario(Mode::Witnessed, 64, |w| {
        w.talk(3)?;
        w.script(&[Act::Backup(I), Act::Backup(R)])?;
        w.talk(3)?;
        w.script(&[Act::Restore(R, 0)])?;
        w.recover()?;
        w.talk(1)?;
        let n = w.history.len();
        for k in 0..n {
            w.script(&[Act::Replay(k, false), Act::Replay(k, true)])?;
        }
        w.recover()?;
        w.talk(1)
    }));
}

/// A witness record that is missing, corrupt, the record of another pool, readable by others, or
/// rolled back on its own behind the pool: the party refuses to open, uses nothing, and the pair
/// does not recover (fail closed).
#[test]
fn every_witness_fault_stops_the_party_and_nothing_is_used() {
    #[derive(Debug, Clone, Copy)]
    enum Fault {
        Missing,
        Corrupt,
        OtherPools,
        Permissions,
        Behind,
    }
    for fault in [
        Fault::Missing,
        Fault::Corrupt,
        Fault::OtherPools,
        Fault::Permissions,
        Fault::Behind,
    ] {
        let mut w = World::new(Mode::WitnessFaults, 64);
        let out = w
            .act(Act::Backup(R))
            .and_then(|()| w.recover())
            .and_then(|()| {
                w.talk(4)?;
                w.act(Act::Crash(R))?;
                let wdir = w.parties[R].wdir.path().to_owned();
                let rec = |t: u8| wdir.join(format!("{}.floor", hex_id(t)));
                match fault {
                    Fault::Missing => std::fs::remove_file(rec(RI_AUTH)).unwrap(),
                    Fault::Corrupt => std::fs::write(rec(RI_ENC), [0u8; 64]).unwrap(),
                    Fault::OtherPools => {
                        std::fs::copy(rec(IR_ENC), rec(RI_ENC)).map(|_| ()).unwrap()
                    }
                    Fault::Permissions => {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(
                            rec(IR_AUTH),
                            std::fs::Permissions::from_mode(0o644),
                        )
                        .unwrap();
                    }
                    Fault::Behind => put(&w.parties[R].backups[0].1),
                }
                w.parties[R].faulted = true;
                let before = w.parties[R].cursors();
                w.act(Act::Step(R))?;
                if !matches!(w.parties[R].st, St::Dead) {
                    return Err(format!("{fault:?}: the party opened"));
                }
                // Nothing moved, except burns a pool already opened before the faulty one may do.
                let after = w.parties[R].cursors();
                if after.iter().zip(before).any(|(a, b)| a < &b) {
                    return Err(format!("{fault:?}: a cursor went backwards"));
                }
                w.recover()
            });
        spend_log::stop();
        out.unwrap_or_else(|e| panic!("{fault:?}: {e}"));
        assert!(w.report.refused_at_end && !w.report.recovered, "{fault:?}");
    }
}
