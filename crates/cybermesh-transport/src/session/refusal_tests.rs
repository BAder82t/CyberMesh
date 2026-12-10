#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A handshake step that fails hands its endpoint back, unsynced
//! (`docs/trust-fabric/design-catch-up.md`, section 5). The pools need not be reopened, and a reopen
//! burns up to one lease of each send pool; the next attempt still needs a fresh sync response from
//! the peer, so a forged handshake message can be tried against one endpoint once per sync.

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
        let pools = tempfile::tempdir().unwrap();
        let witness = tempfile::tempdir().unwrap();
        let w = FileWitness::open(witness.path()).unwrap();
        for (i, t) in tags(role).into_iter().enumerate() {
            let (purpose, n) = if t == IR_ENC || t == RI_ENC {
                (Purpose::Encryption, ENC_LEN)
            } else {
                (Purpose::SlottedAuthentication, AUTH_LEN)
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
        let w = FileWitness::open(self.witness.path()).unwrap();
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
        Endpoint::new(IT, self.role, a, b, c, d, CatchUp::NONE)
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
