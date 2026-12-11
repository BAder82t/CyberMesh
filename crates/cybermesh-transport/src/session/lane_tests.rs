//! Exclusive claims, lanes, and replenishing through the endpoint
//! (`docs/trust-fabric/design-lanes.md`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::path::Path;

use super::tests::{IR_AUTH, IR_ENC, IT, RI_AUTH, RI_ENC, fixture, open_in, plain};
use super::*;
use cybermesh_entropy::{FileWitness, PoolId, Provenance, WitnessError, Witnessing};

const I: Role = Role::Initiator;
const R: Role = Role::Responder;
const TAGS: [u8; 4] = [IR_ENC, IR_AUTH, RI_ENC, RI_AUTH];
const SLOT: u64 = AUTH_SLOT_LEN as u64;
const FOLLOW: CatchUp = CatchUp {
    max_step: 1 << 16,
    budget: 1 << 20,
};

/// Two parties, each with one directory that holds every lane's pools, and for witnessed lanes
/// one witness directory each. Lane `n` uses the pool ids `10 * n + tag`.
struct Lanes {
    di: tempfile::TempDir,
    dr: tempfile::TempDir,
    wi: Option<tempfile::TempDir>,
    wr: Option<tempfile::TempDir>,
}

fn id(lane: u8, tag: u8) -> u8 {
    10 * lane + tag
}

impl Lanes {
    fn new(witnessed: bool) -> Self {
        let dir = || tempfile::tempdir().unwrap();
        Self {
            di: dir(),
            dr: dir(),
            wi: witnessed.then(dir),
            wr: witnessed.then(dir),
        }
    }

    fn dirs(&self, side: Role) -> (&Path, Option<&Path>) {
        match side {
            Role::Initiator => (self.di.path(), self.wi.as_ref().map(|w| w.path())),
            Role::Responder => (self.dr.path(), self.wr.as_ref().map(|w| w.path())),
        }
    }

    /// Provision lane `lane` on both sides: the same four pools, `enc` and `auth` bytes long.
    fn add(&self, lane: u8, enc: usize, auth: usize) {
        for side in [I, R] {
            let (d, w) = self.dirs(side);
            let w = w.map(|w| FileWitness::open_on_pool_file_system(w).unwrap());
            for t in TAGS {
                let (purpose, n) = if t == IR_ENC || t == RI_ENC {
                    (Purpose::Encryption, enc)
                } else {
                    (Purpose::SlottedAuthentication, auth)
                };
                let witnessing = match &w {
                    Some(w) => Witnessing::Witnessed {
                        witness: w,
                        lease: 1,
                    },
                    None => Witnessing::Unwitnessed,
                };
                Pool::create(
                    d,
                    PoolId([id(lane, t); 16]),
                    purpose,
                    Provenance::ProvisionedShared,
                    &fixture(id(lane, t), n),
                    witnessing,
                )
                .unwrap();
            }
        }
    }

    fn pool(&self, lane: u8, side: Role, tag: u8) -> Pool {
        let (d, w) = self.dirs(side);
        open_in(d, w, id(lane, tag))
    }

    fn endpoint(&self, lane: u8, role: Role, cu: CatchUp) -> Result<Endpoint, TransportError> {
        let (se, sa, re, ra) = match role {
            Role::Initiator => (IR_ENC, IR_AUTH, RI_ENC, RI_AUTH),
            Role::Responder => (RI_ENC, RI_AUTH, IR_ENC, IR_AUTH),
        };
        let p = |t| self.pool(lane, role, t);
        self.build(role, [p(se), p(sa), p(re), p(ra)], cu)
    }

    /// `Endpoint::new` for witnessed lanes; unwitnessed lanes need the test-only constructor.
    fn build(
        &self,
        role: Role,
        [a, b, c, d]: [Pool; 4],
        cu: CatchUp,
    ) -> Result<Endpoint, TransportError> {
        if self.wi.is_some() {
            Endpoint::new(IT, role, a, b, c, d, cu)
        } else {
            Endpoint::new_unwitnessed(IT, role, a, b, c, d, cu)
        }
    }

    /// An endpoint whose owner has already applied a fresh sync response.
    fn ep(&self, lane: u8, role: Role, cu: CatchUp) -> Endpoint {
        let ep = self.endpoint(lane, role, cu).unwrap();
        ep.mark_synced();
        ep
    }

    /// The recorded cursors of a lane's pools on both sides, read without opening them.
    fn snapshot(&self, lane: u8) -> [u64; 8] {
        let mut s = [0; 8];
        for (i, side) in [I, R].into_iter().enumerate() {
            for (j, &t) in TAGS.iter().enumerate() {
                s[4 * i + j] = Pool::recorded_stats(self.dirs(side).0, PoolId([id(lane, t); 16]))
                    .unwrap()
                    .consumed;
            }
        }
        s
    }

    fn connect(&self, lane: u8, cu: CatchUp) -> (Session, Session) {
        handshake(self.ep(lane, I, cu), self.ep(lane, R, cu)).unwrap()
    }
}

fn handshake(ei: Endpoint, er: Endpoint) -> Result<(Session, Session), TransportError> {
    let (ini, hello) = Initiator::start(ei)?;
    let (res, reply) = Responder::accept(er, &hello)?;
    let (si, fin) = ini.finish(&reply)?;
    Ok((si, res.finish(&fin)?))
}

/// Each party asks the other and applies the answer: what the start-up rule requires.
fn resync_both(ei: &Endpoint, er: &Endpoint) {
    let mut q = ei.sync_request().unwrap();
    let a = er.sync_response(&q.to_bytes()).unwrap();
    ei.resync(&a, &mut q, u64::MAX).unwrap();
    let mut q = er.sync_request().unwrap();
    let b = ei.sync_response(&q.to_bytes()).unwrap();
    er.resync(&b, &mut q, u64::MAX).unwrap();
}

fn flip_last(m: &[u8]) -> Vec<u8> {
    let mut m = m.to_vec();
    *m.last_mut().unwrap() ^= 1;
    m
}

fn in_use<T: core::fmt::Debug>(r: Result<T, TransportError>, want: &str) {
    assert!(
        matches!(&r, Err(TransportError::PoolInUse { pool }) if *pool == want),
        "{r:?}"
    );
}

#[test]
fn a_second_endpoint_over_the_same_pools_is_refused_until_the_first_is_dropped() {
    let l = Lanes::new(false);
    l.add(0, 1 << 12, 1 << 12);
    for role in [I, R] {
        let first = l.ep(0, role, CatchUp::NONE);
        let before = l.snapshot(0);
        in_use(l.endpoint(0, role, CatchUp::NONE), "send encryption");
        assert_eq!(l.snapshot(0), before);
        drop(first);
        l.endpoint(0, role, CatchUp::NONE).unwrap();
    }
}

#[test]
fn over_witnessed_pools_a_second_endpoint_cannot_even_open_them() {
    let l = Lanes::new(true);
    l.add(0, 1 << 12, 1 << 12);
    let first = l.ep(0, I, CatchUp::NONE);
    let (d, w) = l.dirs(I);
    let w = FileWitness::open_on_pool_file_system(w.unwrap()).unwrap();
    let r = Pool::open(
        d,
        PoolId([id(0, IR_ENC); 16]),
        Witnessing::Witnessed {
            witness: &w,
            lease: 1,
        },
    );
    assert!(
        matches!(r, Err(EntropyError::Witness(WitnessError::Busy))),
        "{r:?}"
    );
    drop(first);
    l.endpoint(0, I, CatchUp::NONE).unwrap();
}

#[test]
fn a_pool_shared_with_another_lane_is_refused_while_that_lane_is_open() {
    let l = Lanes::new(false);
    l.add(0, 1 << 12, 1 << 12);
    l.add(1, 1 << 12, 1 << 12);
    // Lane 1 provisioned by mistake with one of lane 0's pools, in each of the four places.
    let tags = [IR_ENC, IR_AUTH, RI_ENC, RI_AUTH];
    for (k, name) in POOL_NAMES.into_iter().enumerate() {
        let mixed = || {
            let p = |i: usize| l.pool(if i == k { 0 } else { 1 }, I, tags[i]);
            l.build(I, [p(0), p(1), p(2), p(3)], CatchUp::NONE)
        };
        let lane0 = l.ep(0, I, CatchUp::NONE);
        in_use(mixed(), name);
        drop(lane0);
        mixed().unwrap();
    }
}

#[test]
fn the_claims_follow_the_endpoint_and_are_released_on_every_drop() {
    let l = Lanes::new(false);
    l.add(0, 1 << 12, 1 << 12);
    let busy = |role| in_use(l.endpoint(0, role, CatchUp::NONE), "send encryption");
    // Through a handshake that is given up on both sides.
    let (ini, hello) = Initiator::start(l.ep(0, I, CatchUp::NONE)).unwrap();
    busy(I);
    let (res, _lost) = Responder::accept(l.ep(0, R, CatchUp::NONE), &hello).unwrap();
    busy(R);
    let (ei, er) = (ini.abandon(), res.abandon());
    busy(I);
    busy(R);
    drop((ei, er));
    // Released: both sides open again, and resync after the lost reply.
    let (ei, er) = (l.ep(0, I, CatchUp::NONE), l.ep(0, R, CatchUp::NONE));
    resync_both(&ei, &er);
    // Through a whole handshake and a session.
    let (ini, hello) = Initiator::start(ei).unwrap();
    let (res, reply) = Responder::accept(er, &hello).unwrap();
    let (si, fin) = ini.finish(&reply).unwrap();
    let sr = res.finish(&fin).unwrap();
    busy(I);
    busy(R);
    let (ei, er) = (si.into_endpoint(), sr.into_endpoint());
    busy(I);
    busy(R);
    // Through a failed handshake: the responder's endpoint goes with the failure.
    let (_ini, hello) = Initiator::start(ei).unwrap();
    assert!(matches!(
        plain(Responder::accept(er, &flip_last(&hello))),
        Err(TransportError::Authentication)
    ));
    l.endpoint(0, R, CatchUp::NONE).unwrap();
}

#[test]
fn two_lanes_carry_two_sessions_at_once() {
    let l = Lanes::new(true);
    l.add(0, 1 << 14, 1 << 12);
    l.add(1, 64, 1 << 12);
    let (mut a0, mut b0) = l.connect(0, FOLLOW);
    let (mut a1, mut b1) = l.connect(1, FOLLOW);
    // Records interleaved across the two lanes.
    let (r0, r1) = (
        a0.seal(b"lane zero").unwrap(),
        a1.seal(b"lane one").unwrap(),
    );
    let (s1, s0) = (
        b1.seal(b"back on one").unwrap(),
        b0.seal(b"back on zero").unwrap(),
    );
    assert_eq!(b1.open(&r1).unwrap(), Opened::Data(b"lane one".to_vec()));
    assert_eq!(
        a0.open(&s0).unwrap(),
        Opened::Data(b"back on zero".to_vec())
    );
    assert_eq!(b0.open(&r0).unwrap(), Opened::Data(b"lane zero".to_vec()));
    assert_eq!(a1.open(&s1).unwrap(), Opened::Data(b"back on one".to_vec()));
    // A loss on lane 0 is followed at lane 0's next hello; lane 1 is untouched and still open.
    let _lost = a0.seal(b"lost").unwrap();
    let lane1 = l.snapshot(1);
    let (mut a0, mut b0) = handshake(a0.into_endpoint(), b0.into_endpoint()).unwrap();
    assert_eq!(b0.caught_up(), (16, SLOT));
    assert_eq!(l.snapshot(1), lane1);
    assert_eq!(
        b0.open(&a0.seal(b"healed").unwrap()).unwrap(),
        Opened::Data(b"healed".to_vec())
    );
    // Lane 1 runs out; lane 0 goes on.
    loop {
        match a1.seal(b"x") {
            Ok(rec) => {
                b1.open(&rec).unwrap();
            }
            Err(TransportError::KeyExhausted) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert_eq!(
        b0.open(&a0.seal(b"still here").unwrap()).unwrap(),
        Opened::Data(b"still here".to_vec())
    );
}

#[test]
fn a_wrong_lane_fails_at_the_first_hello_and_spends_nothing_on_the_receiver() {
    let l = Lanes::new(false);
    l.add(0, 1 << 12, 1 << 12);
    l.add(1, 1 << 12, 1 << 12);
    let (_ini, hello) = Initiator::start(l.ep(0, I, CatchUp::NONE)).unwrap();
    let before = l.snapshot(1);
    let r = plain(Responder::accept(l.ep(1, R, CatchUp::NONE), &hello));
    assert!(matches!(r, Err(TransportError::Authentication)), "{r:?}");
    assert_eq!(l.snapshot(1), before);
}

#[test]
fn a_wrong_lane_whose_cursors_are_ahead_refuses_the_hello_before_reading_anything() {
    let l = Lanes::new(false);
    l.add(0, 1 << 12, 1 << 12);
    l.add(1, 1 << 12, 1 << 12);
    // Lane 1 has been used; lane 0 is fresh, so its hello names offsets behind lane 1's.
    let (mut a1, mut b1) = l.connect(1, CatchUp::NONE);
    b1.open(&a1.seal(b"on lane one").unwrap()).unwrap();
    drop((a1, b1));
    let (_ini, hello) = Initiator::start(l.ep(0, I, CatchUp::NONE)).unwrap();
    let before = l.snapshot(1);
    let r = plain(Responder::accept(l.ep(1, R, CatchUp::NONE), &hello));
    assert!(matches!(r, Err(TransportError::OutOfStep { .. })), "{r:?}");
    assert_eq!(l.snapshot(1), before);
}

#[test]
fn a_record_from_a_session_on_another_lane_is_refused_before_any_material_is_read() {
    let l = Lanes::new(false);
    l.add(0, 1 << 12, 1 << 12);
    l.add(1, 1 << 12, 1 << 12);
    let (mut a0, _b0) = l.connect(0, CatchUp::NONE);
    let (_a1, mut b1) = l.connect(1, CatchUp::NONE);
    let before = l.snapshot(1);
    let r = b1.open(&a0.seal(b"for lane zero").unwrap());
    assert!(matches!(r, Err(TransportError::WrongSession)), "{r:?}");
    assert_eq!(l.snapshot(1), before);
}

#[test]
fn a_session_replenished_on_both_sides_continues_after_exhaustion() {
    let l = Lanes::new(true);
    l.add(0, 64, 1 << 12);
    let (mut a, mut b) = l.connect(0, FOLLOW);
    // Eight records of a word each use the 64 bytes up.
    for _ in 0..8 {
        b.open(&a.seal(b"abc").unwrap()).unwrap();
    }
    assert!(matches!(a.seal(b"abc"), Err(TransportError::KeyExhausted)));
    // The same next batch on both sides, the receiving side first.
    let batch = fixture(id(0, IR_ENC), 128)[64..].to_vec();
    assert_eq!(
        b.replenish(PoolRole::ReceiveEncryption, 64, &batch)
            .unwrap(),
        Replenished::Appended
    );
    assert_eq!(
        a.replenish(PoolRole::SendEncryption, 64, &batch).unwrap(),
        Replenished::Appended
    );
    // Repeating the call adds nothing.
    assert_eq!(
        a.replenish(PoolRole::SendEncryption, 64, &batch).unwrap(),
        Replenished::AlreadyPresent
    );
    assert_eq!(
        b.open(&a.seal(b"after").unwrap()).unwrap(),
        Opened::Data(b"after".to_vec())
    );
    // The pool's errors come back unchanged.
    let r = a.replenish(PoolRole::SendEncryption, 256, &batch);
    assert!(
        matches!(
            r,
            Err(TransportError::Entropy(EntropyError::CapacityMismatch {
                at: 256,
                committed: 128
            }))
        ),
        "{r:?}"
    );
}

#[test]
fn a_session_whose_authentication_pool_ran_out_continues_after_replenishing() {
    // Four slots: the initiator's hello and finished message, then two records.
    let l = Lanes::new(true);
    l.add(0, 1 << 12, 4 * AUTH_SLOT_LEN);
    let (mut a, mut b) = l.connect(0, FOLLOW);
    for _ in 0..2 {
        b.open(&a.seal(b"abc").unwrap()).unwrap();
    }
    assert!(matches!(a.seal(b"abc"), Err(TransportError::KeyExhausted)));
    let batch = fixture(id(0, IR_AUTH), 6 * AUTH_SLOT_LEN)[4 * AUTH_SLOT_LEN..].to_vec();
    let end = 4 * SLOT;
    assert_eq!(
        b.replenish(PoolRole::ReceiveAuthentication, end, &batch)
            .unwrap(),
        Replenished::Appended
    );
    assert_eq!(
        a.replenish(PoolRole::SendAuthentication, end, &batch)
            .unwrap(),
        Replenished::Appended
    );
    for _ in 0..2 {
        assert_eq!(
            b.open(&a.seal(b"after").unwrap()).unwrap(),
            Opened::Data(b"after".to_vec())
        );
    }
}

#[test]
fn every_pool_role_names_the_right_pool() {
    let l = Lanes::new(false);
    l.add(0, 1 << 12, 1 << 12);
    let ei = l.ep(0, I, CatchUp::NONE);
    let ids = ei.pool_ids();
    assert_eq!(
        ids,
        [IR_ENC, IR_AUTH, RI_ENC, RI_AUTH].map(|t| PoolId([id(0, t); 16]))
    );
    let er = l.ep(0, R, CatchUp::NONE);
    assert_eq!(
        er.pool_ids(),
        [RI_ENC, RI_AUTH, IR_ENC, IR_AUTH].map(|t| PoolId([id(0, t); 16]))
    );
    // Each role reaches its own pool: batches of different lengths, then the pools' ends.
    for (role, n) in [
        (PoolRole::SendEncryption, 8),
        (PoolRole::SendAuthentication, 32),
        (PoolRole::ReceiveEncryption, 16),
        (PoolRole::ReceiveAuthentication, 64),
    ] {
        assert_eq!(
            ei.replenish(role, 1 << 12, &vec![7; n]).unwrap(),
            Replenished::Appended,
            "{role:?}"
        );
    }
    let held = TAGS.map(|t| {
        Pool::recorded_stats(l.di.path(), PoolId([id(0, t); 16]))
            .unwrap()
            .capacity
    });
    // The initiator sends on IR and receives on RI.
    assert_eq!(held, [4096 + 8, 4096 + 32, 4096 + 16, 4096 + 64]);
}
