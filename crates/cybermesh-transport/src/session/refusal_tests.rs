#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A handshake step that fails hands its endpoint back, unsynced
//! (`docs/trust-fabric/design-catch-up.md`, section 5). The pools need not be reopened, and a reopen
//! burns up to one lease of each send pool; the next attempt still needs a fresh sync response from
//! the peer, so a forged handshake message can be tried against one endpoint once per sync.

use std::collections::BTreeMap;

use super::spend_log;
use super::tests::{IR_AUTH, IR_ENC, IT, RI_AUTH, RI_ENC, fixture};
use super::*;
use cybermesh_entropy::{FileWitness, PoolId, Provenance, Witnessing};

/// The send pools' lease, in bytes: a reopen burns up to this much of each.
const LEASE: u64 = 1024;
const ENC_LEN: usize = 1 << 16;
const AUTH_LEN: usize = 1 << 14;
const MAX_BURN: u64 = 1 << 20;
const I: Role = Role::Initiator;
const R: Role = Role::Responder;

/// One party's pool and witness directories. Its send pools are witnessed with a lease of
/// [`LEASE`], its receive pools with a lease of 1, as `Endpoint::new` requires.
struct Side {
    role: Role,
    pools: tempfile::TempDir,
    witness: tempfile::TempDir,
}

/// The pool tags in the order send encryption, send authentication, receive encryption, receive
/// authentication.
fn tags(role: Role) -> [u8; 4] {
    match role {
        Role::Initiator => [IR_ENC, IR_AUTH, RI_ENC, RI_AUTH],
        Role::Responder => [RI_ENC, RI_AUTH, IR_ENC, IR_AUTH],
    }
}

fn lease(i: usize) -> u64 {
    if i < 2 { LEASE } else { 1 }
}

impl Side {
    fn new(role: Role) -> Self {
        Self::sized(role, ENC_LEN, AUTH_LEN)
    }

    /// As [`Side::new`], with encryption pools of `enc` bytes and authentication pools of `auth`.
    fn sized(role: Role, enc: usize, auth: usize) -> Self {
        let pools = tempfile::tempdir().unwrap();
        let witness = tempfile::tempdir().unwrap();
        let w = FileWitness::open_on_pool_file_system(witness.path()).unwrap();
        for (i, t) in tags(role).into_iter().enumerate() {
            let (purpose, n) = if t == IR_ENC || t == RI_ENC {
                (Purpose::Encryption, enc)
            } else {
                (Purpose::SlottedAuthentication, auth)
            };
            Pool::create(
                pools.path(),
                PoolId([t; 16]),
                purpose,
                Provenance::ProvisionedShared,
                &fixture(t, n),
                Witnessing::Witnessed {
                    witness: &w,
                    lease: lease(i),
                },
            )
            .unwrap();
        }
        Self {
            role,
            pools,
            witness,
        }
    }

    /// Open the four pools and build the endpoint, as an application does at start-up: unsynced.
    fn try_open(&self) -> Result<Endpoint, TransportError> {
        self.try_open_with(CatchUp::NONE)
    }

    /// As [`Side::try_open`], following a peer that is ahead within `catch_up`.
    fn try_open_with(&self, catch_up: CatchUp) -> Result<Endpoint, TransportError> {
        let w = FileWitness::open_on_pool_file_system(self.witness.path()).unwrap();
        let t = tags(self.role);
        let pool = |i: usize| -> Result<Pool, TransportError> {
            Ok(Pool::open(
                self.pools.path(),
                PoolId([t[i]; 16]),
                Witnessing::Witnessed {
                    witness: &w,
                    lease: lease(i),
                },
            )?)
        };
        let (a, b, c, d) = (pool(0)?, pool(1)?, pool(2)?, pool(3)?);
        Endpoint::new(IT, self.role, a, b, c, d, catch_up)
    }

    fn open(&self) -> Endpoint {
        self.try_open().unwrap()
    }

    /// The four cursors as recorded on disk, read without opening the pools.
    fn on_disk(&self) -> [u64; 4] {
        tags(self.role).map(|t| {
            Pool::recorded_stats(self.pools.path(), PoolId([t; 16]))
                .unwrap()
                .consumed
        })
    }
}

struct Pair {
    i: Side,
    r: Side,
}

impl Pair {
    fn new() -> Self {
        Self {
            i: Side::new(I),
            r: Side::new(R),
        }
    }

    fn sized(enc: usize, auth: usize) -> Self {
        Self {
            i: Side::sized(I, enc, auth),
            r: Side::sized(R, enc, auth),
        }
    }

    /// Both endpoints opened and synced with each other, as at start-up.
    fn synced(&self) -> (Endpoint, Endpoint) {
        let (ei, er) = (self.i.open(), self.r.open());
        sync(&ei, &er);
        sync(&er, &ei);
        (ei, er)
    }
}

/// `a` asks `b` for a sync response and applies it.
fn sync(a: &Endpoint, b: &Endpoint) {
    let mut req = a.sync_request().unwrap();
    let resp = b.sync_response(&req.to_bytes()).unwrap();
    a.resync(&resp, &mut req, MAX_BURN).unwrap();
    assert!(a.is_synced());
}

fn handshake(ei: Endpoint, er: Endpoint) -> (Session, Session) {
    let (ini, hello) = Initiator::start(ei).unwrap();
    let (res, reply) = Responder::accept(er, &hello).unwrap();
    let (si, fin) = ini.finish(&reply).unwrap();
    (si, res.finish(&fin).unwrap())
}

/// One record each way, checked.
fn talk(a: &mut Session, b: &mut Session) {
    let rec = a.seal(b"ping").unwrap();
    assert_eq!(b.open(&rec).unwrap(), Opened::Data(b"ping".to_vec()));
    let rec = b.seal(b"pong").unwrap();
    assert_eq!(a.open(&rec).unwrap(), Opened::Data(b"pong".to_vec()));
}

fn flip_last(m: &[u8]) -> Vec<u8> {
    let mut m = m.to_vec();
    *m.last_mut().unwrap() ^= 1;
    m
}

/// A pair that has talked once, so that both send pools stand inside a lease.
fn used_pair(p: &Pair) -> (Endpoint, Endpoint) {
    let (ei, er) = p.synced();
    let (mut si, mut sr) = handshake(ei, er);
    talk(&mut si, &mut sr);
    (si.into_endpoint(), sr.into_endpoint())
}

#[test]
fn a_forged_hello_hands_the_endpoint_back_unsynced_and_spends_nothing() {
    let p = Pair::new();
    let (ei, er) = used_pair(&p);
    let (_ini, hello) = Initiator::start(ei).unwrap();
    let (before, disk) = (er.cursors().unwrap(), p.r.on_disk());
    let e = Responder::accept(er, &flip_last(&hello)).unwrap_err();
    assert!(matches!(e.error(), TransportError::Authentication), "{e}");
    let er = e.into_endpoint();
    assert!(!er.is_synced());
    assert_eq!(er.cursors().unwrap(), before);
    assert_eq!(p.r.on_disk(), disk);
}

#[test]
fn the_endpoint_handed_back_needs_a_fresh_sync_before_another_attempt() {
    let p = Pair::new();
    let (ei, er) = used_pair(&p);
    let (ini, hello) = Initiator::start(ei).unwrap();
    let er = Responder::accept(er, &flip_last(&hello))
        .unwrap_err()
        .into_endpoint();
    // Even the genuine hello is refused before it is read: one attempt per sync.
    let before = er.cursors().unwrap();
    let e = Responder::accept(er, &hello).unwrap_err();
    assert!(matches!(e.error(), TransportError::NotSynced), "{e}");
    let er = e.into_endpoint();
    assert_eq!(er.cursors().unwrap(), before);
    // A fresh sync response opens the gate again, and the pair goes on without reopening.
    let ei = ini.abandon();
    sync(&er, &ei);
    let (mut si, mut sr) = handshake(ei, er);
    talk(&mut si, &mut sr);
}

#[test]
fn a_forged_reply_hands_the_initiators_endpoint_back() {
    let p = Pair::new();
    let (ei, er) = used_pair(&p);
    let (ini, hello) = Initiator::start(ei).unwrap();
    let (res, reply) = Responder::accept(er, &hello).unwrap();
    let disk = p.i.on_disk();
    let e = ini.finish(&flip_last(&reply)).unwrap_err();
    assert!(matches!(e.error(), TransportError::Authentication), "{e}");
    let ei = e.into_endpoint();
    assert!(!ei.is_synced());
    assert_eq!(p.i.on_disk(), disk, "a forged reply spends nothing");
    let er = res.abandon();
    sync(&ei, &er);
    let (mut si, mut sr) = handshake(ei, er);
    talk(&mut si, &mut sr);
}

#[test]
fn a_forged_finished_message_hands_the_responders_endpoint_back() {
    let p = Pair::new();
    let (ei, er) = used_pair(&p);
    let (ini, hello) = Initiator::start(ei).unwrap();
    let (res, reply) = Responder::accept(er, &hello).unwrap();
    let (si, fin) = ini.finish(&reply).unwrap();
    let disk = p.r.on_disk();
    let e = res.finish(&flip_last(&fin)).unwrap_err();
    assert!(matches!(e.error(), TransportError::Authentication), "{e}");
    let er = e.into_endpoint();
    assert!(!er.is_synced());
    assert_eq!(
        p.r.on_disk(),
        disk,
        "a forged finished message spends nothing"
    );
    let ei = si.into_endpoint();
    sync(&er, &ei);
    let (mut si, mut sr) = handshake(ei, er);
    talk(&mut si, &mut sr);
}

/// Every way each step can be refused gives back the endpoint it held, unsynced.
#[test]
fn every_failing_step_hands_back_the_endpoint_it_held() {
    let p = Pair::new();
    let back = |e: HandshakeError, ids: [PoolId; 4]| -> Endpoint {
        let ep = e.into_endpoint();
        assert_eq!(ep.pool_ids(), ids);
        assert!(!ep.is_synced());
        ep
    };
    let (ei, er) = p.synced();
    let (ids_i, ids_r) = (ei.pool_ids(), er.pool_ids());

    // start, with a responder's endpoint.
    let e = Initiator::start(er).unwrap_err();
    assert!(matches!(e.error(), TransportError::BadEndpoint(_)), "{e}");
    let er = back(e, ids_r);
    sync(&er, &ei);

    // accept, with an initiator's endpoint.
    let e = Responder::accept(ei, &[0; HELLO_LEN]).unwrap_err();
    assert!(matches!(e.error(), TransportError::BadEndpoint(_)), "{e}");
    let ei = back(e, ids_i);
    sync(&ei, &er);

    // accept, a malformed hello.
    let e = Responder::accept(er, b"nope").unwrap_err();
    assert!(matches!(e.error(), TransportError::Malformed), "{e}");
    let er = back(e, ids_r);
    sync(&er, &ei);

    // A reply from an attempt that is then given up, kept for later.
    let (ini, hello) = Initiator::start(ei).unwrap();
    let (res, old_reply) = Responder::accept(er, &hello).unwrap();
    let (ei, er) = (ini.abandon(), res.abandon());

    // accept, a reply where a hello belongs.
    let e = Responder::accept(er, &old_reply).unwrap_err();
    assert!(matches!(e.error(), TransportError::Malformed), "{e}");
    let er = back(e, ids_r);
    sync(&er, &ei);

    // finish (initiator), the reply to the earlier attempt.
    let (ini, hello) = Initiator::start(ei).unwrap();
    let (res, _reply) = Responder::accept(er, &hello).unwrap();
    let e = ini.finish(&old_reply).unwrap_err();
    assert!(matches!(e.error(), TransportError::WrongSession), "{e}");
    let ei = back(e, ids_i);
    let er = res.abandon();
    sync(&ei, &er);

    // finish (responder), a malformed finished message.
    let (ini, hello) = Initiator::start(ei).unwrap();
    let (res, reply) = Responder::accept(er, &hello).unwrap();
    let (_si, _fin) = ini.finish(&reply).unwrap();
    let e = res.finish(b"nope").unwrap_err();
    assert!(matches!(e.error(), TransportError::Malformed), "{e}");
    back(e, ids_r);
}

/// Unsynced: `start` refuses before it spends anything, and gives the endpoint back.
#[test]
fn an_unsynced_start_hands_the_endpoint_back() {
    let p = Pair::new();
    let (ei, er) = (p.i.open(), p.r.open());
    let disk = p.i.on_disk();
    let e = Initiator::start(ei).unwrap_err();
    assert!(matches!(e.error(), TransportError::NotSynced), "{e}");
    let ei = e.into_endpoint();
    assert_eq!(p.i.on_disk(), disk);
    sync(&ei, &er);
    sync(&er, &ei);
    let (mut si, mut sr) = handshake(ei, er);
    talk(&mut si, &mut sr);
}

/// The endpoint handed back still holds its pools: nobody else can open them until it is dropped.
#[test]
fn the_endpoint_handed_back_still_holds_its_pools() {
    let p = Pair::new();
    let (ei, er) = used_pair(&p);
    let (_ini, hello) = Initiator::start(ei).unwrap();
    let er = Responder::accept(er, &flip_last(&hello))
        .unwrap_err()
        .into_endpoint();
    assert!(p.r.try_open().is_err(), "a second holder opened the pools");
    drop(er);
    p.r.open();
}

/// What the finding was about: reopening after a refusal burns up to one lease of each send pool.
/// The endpoint handed back keeps that material.
#[test]
fn a_reopen_burns_up_to_a_lease_of_each_send_pool_and_the_endpoint_handed_back_does_not() {
    let p = Pair::new();
    let (ei, er) = used_pair(&p);
    let (_ini, hello) = Initiator::start(ei).unwrap();
    let before = p.r.on_disk();
    let er = Responder::accept(er, &flip_last(&hello))
        .unwrap_err()
        .into_endpoint();
    assert_eq!(
        p.r.on_disk(),
        before,
        "the endpoint handed back burned nothing"
    );
    drop(er);
    let reopened = p.r.open();
    let after = p.r.on_disk();
    for i in 0..2 {
        let burned = after[i] - before[i];
        assert!(
            burned > 0 && burned <= LEASE,
            "send pool {i}: a reopen burned {burned} bytes"
        );
    }
    assert_eq!(after[2..], before[2..], "receive pools have a lease of 1");
    drop(reopened);
}

// Each refusal of `follow_hello` and of exhaustion, with the endpoint kept and the pair going on
// (`docs/trust-fabric/review-pad-consumption.md`, section 5). Every use of pool material is checked
// by the spend-log oracle of `adversary_tests.rs`.

const SLOT: u64 = AUTH_SLOT_LEN as u64;

/// The spend-log oracle of `adversary_tests.rs`, for one test: every use of pool material is
/// attributed to the party that made it, and no party uses a position of a pool twice.
struct Oracle {
    used: BTreeMap<(u8, u8), BTreeMap<u64, u64>>,
}

impl Oracle {
    fn new() -> Self {
        spend_log::stop();
        Self {
            used: BTreeMap::new(),
        }
    }

    /// Run `f` as `party`, then check what it used against everything used before.
    fn by<T>(&mut self, party: Role, f: impl FnOnce() -> T) -> T {
        spend_log::act_as(party as u8);
        let t = f();
        for u in spend_log::take() {
            let set = self.used.entry((u.party, u.pool.0[0])).or_default();
            let (s, e) = (u.at, u.at + u.len);
            if let Some((&ps, &pe)) = set.range(..e).next_back() {
                assert!(
                    pe <= s,
                    "REUSE: party {} used [{s}, {e}) of pool {} again (earlier use [{ps}, {pe}))",
                    u.party,
                    u.pool.0[0]
                );
            }
            set.insert(s, e);
        }
        spend_log::stop();
        t
    }

    /// `a`, of `party`, asks `b` for a sync response and applies it.
    fn sync(&mut self, party: Role, a: &Endpoint, b: &Endpoint) {
        let mut req = self.by(party, || a.sync_request().unwrap());
        let resp = self.by(other(party), || b.sync_response(&req.to_bytes()).unwrap());
        self.by(party, || a.resync(&resp, &mut req, MAX_BURN).unwrap());
        assert!(a.is_synced());
    }

    /// Both endpoints opened and synced with each other, as at start-up.
    fn synced(&mut self, p: &Pair, catch_up: CatchUp) -> (Endpoint, Endpoint) {
        let ei = p.i.try_open_with(catch_up).unwrap();
        let er = p.r.try_open_with(catch_up).unwrap();
        self.sync(I, &ei, &er);
        self.sync(R, &er, &ei);
        (ei, er)
    }

    fn handshake(&mut self, ei: Endpoint, er: Endpoint) -> (Session, Session) {
        let (ini, hello) = self.by(I, || Initiator::start(ei).unwrap());
        let (res, reply) = self.by(R, || Responder::accept(er, &hello).unwrap());
        let (si, fin) = self.by(I, || ini.finish(&reply).unwrap());
        let sr = self.by(R, || res.finish(&fin).unwrap());
        (si, sr)
    }

    /// One record each way, checked: the initiator's session first.
    fn talk(&mut self, si: &mut Session, sr: &mut Session) {
        let rec = self.by(I, || si.seal(b"ping").unwrap());
        let got = self.by(R, || sr.open(&rec).unwrap());
        assert_eq!(got, Opened::Data(b"ping".to_vec()));
        let rec = self.by(R, || sr.seal(b"pong").unwrap());
        let got = self.by(I, || si.open(&rec).unwrap());
        assert_eq!(got, Opened::Data(b"pong".to_vec()));
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        spend_log::stop();
    }
}

fn other(r: Role) -> Role {
    match r {
        Role::Initiator => Role::Responder,
        Role::Responder => Role::Initiator,
    }
}

/// A refused step: the reason is the one expected, and the endpoint comes back unsynced, holding
/// the same four pools, with its cursors in memory and on disk still at `disk`.
fn handed_back(
    side: &Side,
    disk: [u64; 4],
    e: HandshakeError,
    want: impl Fn(&TransportError) -> bool,
) -> Endpoint {
    assert!(want(e.error()), "refused for another reason: {e}");
    let ep = e.into_endpoint();
    assert!(!ep.is_synced());
    assert_eq!(ep.pool_ids(), tags(side.role).map(|t| PoolId([t; 16])));
    assert_eq!(side.on_disk(), disk, "the refused step spent something");
    let c = ep.cursors().unwrap();
    assert_eq!([c.send_enc, c.send_auth, c.recv_enc, c.recv_auth], disk);
    ep
}

/// The same message again, without a sync in between: refused before it is read.
fn needs_a_sync(side: &Side, e: HandshakeError) -> Endpoint {
    let disk = side.on_disk();
    handed_back(side, disk, e, |e| matches!(e, TransportError::NotSynced))
}

/// A hello with another profile announced.
fn downgraded(hello: &[u8]) -> Vec<u8> {
    let mut h = hello.to_vec();
    h[2] ^= 0x80;
    h
}

/// A hello with its two offsets replaced and its tag left as it was.
fn with_offsets(hello: &[u8], auth: u64, enc: u64) -> Vec<u8> {
    let mut h = hello.to_vec();
    h[20..28].copy_from_slice(&auth.to_be_bytes());
    h[28..36].copy_from_slice(&enc.to_be_bytes());
    h
}

fn offsets(hello: &[u8]) -> (u64, u64) {
    let at = |i: usize| u64::from_be_bytes(hello[i..i + 8].try_into().unwrap());
    (at(20), at(28))
}

/// Append `n` bytes to `ep`'s copy of pool `tag`, which holds `at` bytes. The batch is the same for
/// both parties.
fn append(ep: &Endpoint, tag: u8, at: usize, n: usize) {
    let batch = &fixture(tag, at + n)[at..];
    let auth = tag == IR_AUTH || tag == RI_AUTH;
    let sends = (tag == IR_ENC || tag == IR_AUTH) == (ep.role() == I);
    let pool = match (auth, sends) {
        (false, true) => PoolRole::SendEncryption,
        (true, true) => PoolRole::SendAuthentication,
        (false, false) => PoolRole::ReceiveEncryption,
        (true, false) => PoolRole::ReceiveAuthentication,
    };
    ep.replenish(pool, at as u64, batch).unwrap();
}

#[test]
fn a_downgraded_hello_hands_the_endpoint_back_and_the_pair_goes_on_after_a_sync() {
    let p = Pair::new();
    let mut o = Oracle::new();
    let (ei, er) = o.synced(&p, CatchUp::NONE);
    let (mut si, mut sr) = o.handshake(ei, er);
    o.talk(&mut si, &mut sr);

    // At the responder.
    let (ini, hello) = o.by(I, || Initiator::start(si.into_endpoint()).unwrap());
    let er = sr.into_endpoint();
    let disk = p.r.on_disk();
    let e = o.by(R, || {
        Responder::accept(er, &downgraded(&hello)).unwrap_err()
    });
    let er = handed_back(
        &p.r,
        disk,
        e,
        |e| matches!(e, TransportError::Downgrade(v) if *v == hello[2] ^ 0x80),
    );
    let er = needs_a_sync(&p.r, o.by(R, || Responder::accept(er, &hello).unwrap_err()));
    let ei = ini.abandon();
    o.sync(R, &er, &ei);
    let (mut si, mut sr) = o.handshake(ei, er);
    o.talk(&mut si, &mut sr);

    // At the initiator.
    let (ini, hello) = o.by(I, || Initiator::start(si.into_endpoint()).unwrap());
    let (res, reply) = o.by(R, || Responder::accept(sr.into_endpoint(), &hello).unwrap());
    let disk = p.i.on_disk();
    let e = o.by(I, || ini.finish(&downgraded(&reply)).unwrap_err());
    let ei = handed_back(&p.i, disk, e, |e| matches!(e, TransportError::Downgrade(_)));
    let er = res.abandon();
    o.sync(I, &ei, &er);
    let (mut si, mut sr) = o.handshake(ei, er);
    o.talk(&mut si, &mut sr);
}

#[test]
fn a_hello_behind_this_side_hands_the_endpoint_back_and_the_pair_goes_on_after_a_sync() {
    let p = Pair::new();
    let mut o = Oracle::new();
    let (ei, er) = o.synced(&p, CatchUp::NONE);
    // A first session, whose hellos an attacker records.
    let (ini, old_hello) = o.by(I, || Initiator::start(ei).unwrap());
    let (res, old_reply) = o.by(R, || Responder::accept(er, &old_hello).unwrap());
    let (mut si, fin) = o.by(I, || ini.finish(&old_reply).unwrap());
    let mut sr = o.by(R, || res.finish(&fin).unwrap());
    o.talk(&mut si, &mut sr);
    let (ei, er) = (si.into_endpoint(), sr.into_endpoint());

    // At the responder: the recorded hello, replayed. Its offsets are spent here already.
    let disk = p.r.on_disk();
    let e = o.by(R, || Responder::accept(er, &old_hello).unwrap_err());
    let er = handed_back(&p.r, disk, e, |e| {
        matches!(e, TransportError::OutOfStep { .. })
    });
    let er = needs_a_sync(
        &p.r,
        o.by(R, || Responder::accept(er, &old_hello).unwrap_err()),
    );
    o.sync(R, &er, &ei);

    // At the initiator: this attempt's reply with the recorded reply's offsets. They are checked
    // before the tag, so nothing is read.
    let (ini, hello) = o.by(I, || Initiator::start(ei).unwrap());
    let (res, reply) = o.by(R, || Responder::accept(er, &hello).unwrap());
    let (a, e) = offsets(&old_reply);
    let disk = p.i.on_disk();
    let err = o.by(I, || ini.finish(&with_offsets(&reply, a, e)).unwrap_err());
    let ei = handed_back(&p.i, disk, err, |e| {
        matches!(e, TransportError::OutOfStep { .. })
    });
    let er = res.abandon();
    o.sync(I, &ei, &er);
    let (mut si, mut sr) = o.handshake(ei, er);
    o.talk(&mut si, &mut sr);
}

#[test]
fn a_hello_further_ahead_than_max_step_hands_the_endpoint_back_and_a_sync_burns_the_gap() {
    let cu = CatchUp {
        max_step: 64,
        budget: 1 << 20,
    };
    let refused = |e: &TransportError| {
        matches!(
            e,
            TransportError::CatchUpExceedsPolicy {
                pool: "encryption pool",
                gap: 112,
                max: 64
            }
        )
    };
    let p = Pair::new();
    let mut o = Oracle::new();
    let (ei, er) = o.synced(&p, cu);
    let (mut si, sr) = o.handshake(ei, er);

    // At the responder: a lost record of 100 bytes is 112 bytes of pad.
    let _lost = o.by(I, || si.seal(&[1; 100]).unwrap());
    let (ini, hello) = o.by(I, || Initiator::start(si.into_endpoint()).unwrap());
    let er = sr.into_endpoint();
    let disk = p.r.on_disk();
    let e = o.by(R, || Responder::accept(er, &hello).unwrap_err());
    let er = handed_back(&p.r, disk, e, refused);
    let er = needs_a_sync(&p.r, o.by(R, || Responder::accept(er, &hello).unwrap_err()));
    let ei = ini.abandon();
    o.sync(R, &er, &ei);
    let (mut si, mut sr) = o.handshake(ei, er);
    assert_eq!(sr.caught_up(), (0, 0), "the sync burned the gap");
    o.talk(&mut si, &mut sr);

    // At the initiator.
    let _lost = o.by(R, || sr.seal(&[2; 100]).unwrap());
    let (ini, hello) = o.by(I, || Initiator::start(si.into_endpoint()).unwrap());
    let (res, reply) = o.by(R, || Responder::accept(sr.into_endpoint(), &hello).unwrap());
    let disk = p.i.on_disk();
    let e = o.by(I, || ini.finish(&reply).unwrap_err());
    let ei = handed_back(&p.i, disk, e, refused);
    let er = res.abandon();
    o.sync(I, &ei, &er);
    let (mut si, mut sr) = o.handshake(ei, er);
    assert_eq!(si.caught_up(), (0, 0), "the sync burned the gap");
    o.talk(&mut si, &mut sr);
}

#[test]
fn a_catch_up_over_the_budget_hands_the_endpoint_back_and_a_sync_makes_the_budget_whole() {
    let cu = CatchUp {
        max_step: 1 << 16,
        budget: 100,
    };
    // One lost empty record: a word of pad and a slot.
    let lost_empty = (8, SLOT);
    let p = Pair::new();
    let mut o = Oracle::new();
    let (ei, er) = o.synced(&p, cu);
    let (mut si, mut sr) = o.handshake(ei, er);
    // Two catch-ups of 40 bytes each fit in the budget of 100.
    for _ in 0..2 {
        let _lost = o.by(I, || si.seal(&[]).unwrap());
        (si, sr) = o.handshake(si.into_endpoint(), sr.into_endpoint());
        assert_eq!(sr.caught_up(), lost_empty);
    }
    // A third does not: 40 bytes, 20 left.
    let _lost = o.by(I, || si.seal(&[]).unwrap());
    let (ini, hello) = o.by(I, || Initiator::start(si.into_endpoint()).unwrap());
    let er = sr.into_endpoint();
    let disk = p.r.on_disk();
    let e = o.by(R, || Responder::accept(er, &hello).unwrap_err());
    let er = handed_back(&p.r, disk, e, |e| {
        matches!(e, TransportError::CatchUpBudget { gap: 40, left: 20 })
    });
    let er = needs_a_sync(&p.r, o.by(R, || Responder::accept(er, &hello).unwrap_err()));
    // The sync burns the gap and makes the budget whole: two more catch-ups fit.
    let ei = ini.abandon();
    o.sync(R, &er, &ei);
    let (mut si, mut sr) = o.handshake(ei, er);
    assert_eq!(sr.caught_up(), (0, 0));
    for _ in 0..2 {
        let _lost = o.by(I, || si.seal(&[]).unwrap());
        (si, sr) = o.handshake(si.into_endpoint(), sr.into_endpoint());
        assert_eq!(sr.caught_up(), lost_empty);
    }
    o.talk(&mut si, &mut sr);
}

/// Authentication pools of three slots: start-up syncs and one handshake leave the initiator's
/// with none and the responder's with one.
const AUTH3: usize = 3 * AUTH_SLOT_LEN;
const MORE: usize = 8 * AUTH_SLOT_LEN;
const SMALL_ENC: usize = 1 << 10;

#[test]
fn an_exhausted_send_pool_hands_the_endpoint_back_and_the_pair_goes_on_once_replenished() {
    let p = Pair::sized(SMALL_ENC, AUTH3);
    let mut o = Oracle::new();
    let (ei, er) = o.synced(&p, CatchUp::NONE);
    let (si, sr) = o.handshake(ei, er);
    let (ei, er) = (si.into_endpoint(), sr.into_endpoint());
    let disk = p.i.on_disk();
    let e = o.by(I, || Initiator::start(ei).unwrap_err());
    let ei = handed_back(&p.i, disk, e, |e| {
        matches!(
            e,
            TransportError::Entropy(EntropyError::Exhausted { remaining: 0, .. })
        )
    });
    // Both parties append the same batches; the initiator still needs a fresh sync to start.
    for t in [IR_AUTH, RI_AUTH] {
        append(&ei, t, AUTH3, MORE);
        append(&er, t, AUTH3, MORE);
    }
    let ei = needs_a_sync(&p.i, o.by(I, || Initiator::start(ei).unwrap_err()));
    o.sync(I, &ei, &er);
    let (mut si, mut sr) = o.handshake(ei, er);
    o.talk(&mut si, &mut sr);
}

#[test]
fn an_exhausted_receive_pool_hands_the_endpoint_back_and_the_pair_goes_on_once_replenished() {
    let p = Pair::sized(SMALL_ENC, AUTH3);
    let mut o = Oracle::new();
    let (ei, er) = o.synced(&p, CatchUp::NONE);
    let (si, sr) = o.handshake(ei, er);
    let (ei, er) = (si.into_endpoint(), sr.into_endpoint());
    // The initiator has appended a batch to its pool; the responder's copy has not yet.
    append(&ei, IR_AUTH, AUTH3, MORE);
    let (ini, hello) = o.by(I, || Initiator::start(ei).unwrap());
    let disk = p.r.on_disk();
    let e = o.by(R, || Responder::accept(er, &hello).unwrap_err());
    let er = handed_back(&p.r, disk, e, |e| {
        matches!(
            e,
            TransportError::Entropy(EntropyError::Exhausted {
                remaining: 0,
                requested: AUTH_SLOT_LEN
            })
        )
    });
    append(&er, IR_AUTH, AUTH3, MORE);
    let er = needs_a_sync(&p.r, o.by(R, || Responder::accept(er, &hello).unwrap_err()));
    let ei = ini.abandon();
    append(&ei, RI_AUTH, AUTH3, MORE);
    append(&er, RI_AUTH, AUTH3, MORE);
    o.sync(R, &er, &ei);
    let (mut si, mut sr) = o.handshake(ei, er);
    o.talk(&mut si, &mut sr);
}

/// A step that fails after it has spent: the initiator follows and spends the responder's hello,
/// then has no slot for its finished message. What was spent stays spent, the endpoint comes back
/// unsynced, and nothing is used twice afterwards.
#[test]
fn an_initiator_with_no_slot_for_its_finished_message_keeps_what_it_spent_and_goes_on() {
    let p = Pair::sized(SMALL_ENC, AUTH3 + AUTH_SLOT_LEN);
    let auth = AUTH3 + AUTH_SLOT_LEN;
    let mut o = Oracle::new();
    let (ei, er) = o.synced(&p, CatchUp::NONE);
    let (si, sr) = o.handshake(ei, er);
    // The initiator's pool has one slot left: the hello takes it.
    let (ini, hello) = o.by(I, || Initiator::start(si.into_endpoint()).unwrap());
    let (res, reply) = o.by(R, || Responder::accept(sr.into_endpoint(), &hello).unwrap());
    let before = p.i.on_disk();
    let e = o.by(I, || ini.finish(&reply).unwrap_err());
    assert!(
        matches!(
            e.error(),
            TransportError::Entropy(EntropyError::Exhausted { remaining: 0, .. })
        ),
        "{e}"
    );
    let ei = e.into_endpoint();
    assert!(!ei.is_synced());
    let after = p.i.on_disk();
    let mut spent = before;
    spent[3] += SLOT; // the responder's hello, verified and spent
    assert_eq!(after, spent);
    let er = res.abandon();
    for t in [IR_AUTH, RI_AUTH] {
        append(&ei, t, auth, MORE);
        append(&er, t, auth, MORE);
    }
    o.sync(I, &ei, &er);
    let (mut si, mut sr) = o.handshake(ei, er);
    o.talk(&mut si, &mut sr);
}

/// The oracle itself: a party that uses a position of a pool twice is caught.
#[test]
#[should_panic(expected = "REUSE")]
fn the_oracle_catches_a_position_used_twice() {
    let mut o = Oracle::new();
    let pool = PoolId([IR_AUTH; 16]);
    o.by(I, || spend_log::record(pool, 64, SLOT));
    // The other party may use the same position: it holds the other copy.
    o.by(R, || spend_log::record(pool, 64, SLOT));
    o.by(I, || spend_log::record(pool, 80, SLOT));
}
