//! Restores against witnessed pools.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use crate::session::tests::{IR_AUTH, IR_ENC, IT, RI_AUTH, RI_ENC, fixture, plain};
use crate::{Initiator, Opened, Responder, Role, Session};
use cybermesh_entropy::{FileWitness, Pool, PoolId, Provenance, Purpose, Witnessing};
use std::path::Path;
use tempfile::TempDir;

const POLICY: u64 = 1 << 20;
const SEND_LEASE: u64 = 256;
const TAGS: [u8; 4] = [IR_ENC, IR_AUTH, RI_ENC, RI_AUTH];

struct Party {
    role: Role,
    pools: TempDir,
    witness: TempDir,
}

fn sends(role: Role, tag: u8) -> bool {
    (tag == IR_ENC || tag == IR_AUTH) == (role == Role::Initiator)
}

impl Party {
    fn new(role: Role) -> Self {
        let p = Self {
            role,
            pools: tempfile::tempdir().unwrap(),
            witness: tempfile::tempdir().unwrap(),
        };
        let w = FileWitness::open_on_pool_file_system(p.witness.path()).unwrap();
        for tag in TAGS {
            let (purpose, n) = if tag == IR_ENC || tag == RI_ENC {
                (Purpose::Encryption, 1 << 16)
            } else {
                (Purpose::SlottedAuthentication, 1 << 13)
            };
            Pool::create(
                p.pools.path(),
                PoolId([tag; 16]),
                purpose,
                Provenance::ProvisionedShared,
                &fixture(tag, n),
                Witnessing::Witnessed {
                    witness: &w,
                    lease: 1,
                },
            )
            .unwrap();
        }
        p
    }

    fn endpoint_with(&self, recv_lease: u64) -> Result<Endpoint, TransportError> {
        let w = FileWitness::open_on_pool_file_system(self.witness.path()).unwrap();
        let open = |tag: u8| {
            let lease = if sends(self.role, tag) {
                SEND_LEASE
            } else {
                recv_lease
            };
            Pool::open(
                self.pools.path(),
                PoolId([tag; 16]),
                Witnessing::Witnessed { witness: &w, lease },
            )
            .unwrap()
        };
        let (se, sa, re, ra) = match self.role {
            Role::Initiator => (IR_ENC, IR_AUTH, RI_ENC, RI_AUTH),
            Role::Responder => (RI_ENC, RI_AUTH, IR_ENC, IR_AUTH),
        };
        Endpoint::new(
            IT,
            self.role,
            open(se),
            open(sa),
            open(re),
            open(ra),
            crate::CatchUp::NONE,
        )
    }

    fn endpoint(&self) -> Endpoint {
        self.endpoint_with(1).unwrap()
    }

    fn backup(&self) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        files(self.pools.path())
    }
}

fn files(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            let b = std::fs::read(&p).unwrap();
            (p, b)
        })
        .collect()
}

fn restore(backup: &[(std::path::PathBuf, Vec<u8>)]) {
    for (p, b) in backup {
        std::fs::write(p, b).unwrap();
    }
}

fn pair() -> (Party, Party) {
    (Party::new(Role::Initiator), Party::new(Role::Responder))
}

fn ask(a: &Endpoint, b: &Endpoint) {
    let mut rq = a.sync_request().unwrap();
    let resp = b.sync_response(&rq.to_bytes()).unwrap();
    a.resync(&resp, &mut rq, POLICY).unwrap();
}

fn sync_both(i: &Endpoint, r: &Endpoint) {
    ask(i, r);
    ask(r, i);
}

fn connect(i: Endpoint, r: Endpoint) -> (Session, Session) {
    let (ini, hello) = Initiator::start(i).unwrap();
    let (res, reply) = Responder::accept(r, &hello).unwrap();
    let (a, fin) = ini.finish(&reply).unwrap();
    (a, res.finish(&fin).unwrap())
}

fn talk(a: &mut Session, b: &mut Session, text: &[u8]) {
    let rec = a.seal(text).unwrap();
    assert_eq!(b.open(&rec).unwrap(), Opened::Data(text.to_vec()));
}

#[test]
fn a_restart_with_a_lease_on_the_send_pools_heals_in_either_order() {
    let (i, r) = pair();
    {
        let (ei, er) = (i.endpoint(), r.endpoint());
        sync_both(&ei, &er);
        let (mut a, mut b) = connect(ei, er);
        talk(&mut a, &mut b, b"before the restart");
    }
    for initiator_first in [true, false] {
        let (ei, er) = (i.endpoint(), r.endpoint());
        assert!(!ei.restore_detected().unwrap());
        if initiator_first {
            sync_both(&ei, &er);
        } else {
            ask(&er, &ei);
            ask(&ei, &er);
        }
        let (mut a, mut b) = connect(ei, er);
        talk(&mut a, &mut b, b"after the restart");
    }
}

#[test]
fn a_lease_on_a_receive_pool_is_refused() {
    let (i, _) = pair();
    assert!(matches!(
        i.endpoint_with(64),
        Err(TransportError::BadEndpoint(_))
    ));
}

/// The case the start-up rule alone does not cover: a record lost in flight, then a restore.
#[test]
fn a_restored_party_never_reuses_material_of_a_message_that_was_lost() {
    let (i, r) = pair();
    let saved = i.backup();
    let lost_end = {
        let (ei, er) = (i.endpoint(), r.endpoint());
        sync_both(&ei, &er);
        let (mut a, _b) = connect(ei, er);
        let _lost = a.seal(b"never delivered").unwrap();
        a.into_endpoint().cursors().unwrap()
    };
    restore(&saved);
    let (ei, er) = (i.endpoint(), r.endpoint());
    assert!(ei.restore_detected().unwrap());
    assert!(!ei.is_synced());
    let now = ei.cursors().unwrap();
    assert!(now.send_enc >= lost_end.send_enc && now.send_auth >= lost_end.send_auth);
    sync_both(&ei, &er);
    let (mut a, mut b) = connect(ei, er);
    talk(&mut a, &mut b, b"healed");
}

#[test]
fn restoring_both_parties_reuses_nothing() {
    let (i, r) = pair();
    let (si, sr) = (i.backup(), r.backup());
    let used = {
        let (ei, er) = (i.endpoint(), r.endpoint());
        sync_both(&ei, &er);
        let (mut a, mut b) = connect(ei, er);
        talk(&mut a, &mut b, b"first use of the pad");
        (
            a.into_endpoint().cursors().unwrap(),
            b.into_endpoint().cursors().unwrap(),
        )
    };
    restore(&si);
    restore(&sr);
    let (ei, er) = (i.endpoint(), r.endpoint());
    assert!(ei.restore_detected().unwrap() && er.restore_detected().unwrap());
    assert!(ei.cursors().unwrap().send_enc >= used.0.send_enc);
    assert!(er.cursors().unwrap().send_enc >= used.1.send_enc);
    sync_both(&ei, &er);
    let (mut a, mut b) = connect(ei, er);
    talk(&mut a, &mut b, b"fresh pad");
}

#[test]
fn a_rollback_under_a_live_endpoint_closes_the_gate_until_it_syncs_again() {
    let (i, r) = pair();
    let (ei, er) = (i.endpoint(), r.endpoint());
    sync_both(&ei, &er);
    let saved = i.backup();
    let (a, b) = connect(ei, er);
    let (ei, er) = (a.into_endpoint(), b.into_endpoint());
    assert!(ei.is_synced());
    restore(&saved);
    assert!(matches!(
        plain(Initiator::start(ei)),
        Err(TransportError::NotSynced)
    ));
    let ei = i.endpoint();
    sync_both(&ei, &er);
    let (mut a, mut b) = connect(ei, er);
    talk(&mut a, &mut b, b"after the live rollback");
}

#[test]
fn a_handshake_given_up_after_a_rollback_still_closes_the_gate() {
    let (i, r) = pair();
    let (ei, er) = (i.endpoint(), r.endpoint());
    sync_both(&ei, &er);
    let (saved_i, saved_r) = (i.backup(), r.backup());
    let (ini, hello) = Initiator::start(ei).unwrap();
    let (res, _reply) = Responder::accept(er, &hello).unwrap();
    let (ei, er) = (ini.abandon(), res.abandon());
    assert!(ei.is_synced() && er.is_synced());
    restore(&saved_i);
    restore(&saved_r);
    assert!(matches!(
        plain(Initiator::start(ei)),
        Err(TransportError::NotSynced)
    ));
    assert!(matches!(
        plain(Responder::accept(er, &hello)),
        Err(TransportError::NotSynced)
    ));
}

/// A restart near the end of a pool leaves the restarted cursor at the end, a word past the peer:
/// the peer must be able to follow.
#[test]
fn a_restart_near_the_end_of_a_pool_does_not_leave_the_pair_stuck() {
    let (i, r) = pair();
    {
        let (ei, er) = (i.endpoint(), r.endpoint());
        sync_both(&ei, &er);
        for (ep, name) in [(&ei, "send encryption"), (&er, "receive encryption")] {
            let pool = ep.pools().into_iter().find(|(n, _)| *n == name).unwrap().1;
            let left = pool.stats().unwrap().remaining as usize;
            pool.reserve(left - 304).unwrap();
            pool.reserve(104).unwrap();
            pool.reserve(192).unwrap();
        }
    }
    let (ei, er) = (i.endpoint(), r.endpoint());
    sync_both(&ei, &er);
    assert_eq!(
        ei.cursors().unwrap().send_enc,
        er.cursors().unwrap().recv_enc
    );
}
