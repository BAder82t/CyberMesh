//! Following a peer whose hello is ahead (`docs/trust-fabric/design-catch-up.md`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::path::{Path, PathBuf};

use super::catch_up_crash::{self, Step};
use super::tests::{IR_AUTH, IR_ENC, IT, RI_AUTH, RI_ENC, Rig, big, fixture, open_in, plain};
use super::*;
use cybermesh_entropy::{PoolId, Provenance, Witnessing};

const FOLLOW: CatchUp = CatchUp {
    max_step: 1 << 16,
    budget: 1 << 20,
};
const TAGS: [u8; 4] = [IR_ENC, IR_AUTH, RI_ENC, RI_AUTH];
const SLOT: u64 = AUTH_SLOT_LEN as u64;
const I: Role = Role::Initiator;
const R: Role = Role::Responder;

/// Catch-up needs witnessed pools (section 3 of the design): the rig for it.
fn wbig() -> Rig {
    Rig::witnessed(1 << 18, 1 << 12)
}

/// One side's recorded cursor of a pool, read without opening it: a witnessed pool admits one
/// handle at a time, and an endpoint may hold it.
fn used(rig: &Rig, side: Role, tag: u8) -> u64 {
    Pool::recorded_stats(rig.dirs(side).0, PoolId([tag; 16]))
        .unwrap()
        .consumed
}

/// All eight durable cursors: the initiator's copies of the four pools, then the responder's.
fn snapshot(rig: &Rig) -> [u64; 8] {
    let mut s = [0; 8];
    for (i, &t) in TAGS.iter().enumerate() {
        s[i] = used(rig, I, t);
        s[4 + i] = used(rig, R, t);
    }
    s
}

/// The cursors of the four send pools, each read from its sender.
fn sent(rig: &Rig) -> [u64; 4] {
    [
        used(rig, I, IR_ENC),
        used(rig, I, IR_AUTH),
        used(rig, R, RI_ENC),
        used(rig, R, RI_AUTH),
    ]
}

/// Every pool's sender and receiver stand at the same offset.
fn in_step(rig: &Rig) -> bool {
    TAGS.iter().all(|&t| used(rig, I, t) == used(rig, R, t))
}

/// No receiver is past its sender (`design-peer-sync.md`, section 2).
fn receivers_not_ahead(rig: &Rig) -> bool {
    [IR_ENC, IR_AUTH]
        .iter()
        .all(|&t| used(rig, R, t) <= used(rig, I, t))
        && [RI_ENC, RI_AUTH]
            .iter()
            .all(|&t| used(rig, I, t) <= used(rig, R, t))
}

fn handshake(ei: Endpoint, er: Endpoint) -> Result<(Session, Session), TransportError> {
    let (ini, hello) = Initiator::start(ei)?;
    let (res, reply) = Responder::accept(er, &hello)?;
    let (si, fin) = ini.finish(&reply)?;
    Ok((si, res.finish(&fin)?))
}

fn talk(a: &mut Session, b: &mut Session) {
    for m in [b"one".to_vec(), vec![7; 100], vec![]] {
        assert_eq!(
            b.open(&a.seal(&m).unwrap()).unwrap(),
            Opened::Data(m.clone())
        );
        assert_eq!(a.open(&b.seal(&m).unwrap()).unwrap(), Opened::Data(m));
    }
}

/// Encryption pad spent by a record carrying `n` data bytes.
fn frame(n: usize) -> u64 {
    (5 + n).max(MIN_FRAME).next_multiple_of(WORD_LEN) as u64
}

/// The hello with its two offsets replaced and its tag left as it was.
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

/// Each party asks the other and applies the answer: what the start-up rule requires.
fn resync_both(ei: &Endpoint, er: &Endpoint) {
    let mut q = ei.sync_request().unwrap();
    let a = er.sync_response(&q.to_bytes()).unwrap();
    ei.resync(&a, &mut q, u64::MAX).unwrap();
    let mut q = er.sync_request().unwrap();
    let b = ei.sync_response(&q.to_bytes()).unwrap();
    er.resync(&b, &mut q, u64::MAX).unwrap();
}

fn pair(rig: &Rig, cu: CatchUp) -> (Session, Session) {
    handshake(rig.ep_with(I, cu), rig.ep_with(R, cu)).unwrap()
}

#[test]
fn lost_records_from_the_initiator_are_followed_at_the_next_hello() {
    let rig = wbig();
    let (mut a, b) = pair(&rig, FOLLOW);
    for n in [0, 3, 100] {
        let _lost = a.seal(&vec![1; n]).unwrap();
    }
    let (ei, er) = (a.into_endpoint(), b.into_endpoint());
    assert!(!in_step(&rig));
    let (mut a, mut b) = handshake(ei, er).unwrap();
    assert_eq!(b.caught_up(), (frame(0) + frame(3) + frame(100), 3 * SLOT));
    assert_eq!(a.caught_up(), (0, 0));
    talk(&mut a, &mut b);
    drop((a, b));
    assert!(in_step(&rig));
}

#[test]
fn lost_records_from_the_responder_are_followed_by_the_initiator() {
    let rig = wbig();
    let (a, mut b) = pair(&rig, FOLLOW);
    for n in [5, 64] {
        let _lost = b.seal(&vec![2; n]).unwrap();
    }
    let (mut a, mut b) = handshake(a.into_endpoint(), b.into_endpoint()).unwrap();
    assert_eq!(a.caught_up(), (frame(5) + frame(64), 2 * SLOT));
    assert_eq!(b.caught_up(), (0, 0));
    talk(&mut a, &mut b);
    drop((a, b));
    assert!(in_step(&rig));
}

#[test]
fn losses_in_both_directions_are_healed_by_one_handshake() {
    let rig = wbig();
    let (mut a, mut b) = pair(&rig, FOLLOW);
    let _lost = a.seal(b"to the responder").unwrap();
    let _lost = b.seal(b"to the initiator").unwrap();
    let (mut a, mut b) = handshake(a.into_endpoint(), b.into_endpoint()).unwrap();
    assert_eq!(a.caught_up(), (frame(16), SLOT));
    assert_eq!(b.caught_up(), (frame(16), SLOT));
    talk(&mut a, &mut b);
    drop((a, b));
    assert!(in_step(&rig));
}

#[test]
fn a_lost_initiator_hello_is_followed_after_the_initiator_gives_up() {
    let rig = wbig();
    let (ini, _lost) = Initiator::start(rig.ep_with(I, FOLLOW)).unwrap();
    let (mut a, mut b) = handshake(ini.abandon(), rig.ep_with(R, FOLLOW)).unwrap();
    assert_eq!(b.caught_up(), (0, SLOT));
    assert_eq!(a.caught_up(), (0, 0));
    talk(&mut a, &mut b);
    drop((a, b));
    assert!(in_step(&rig));
}

#[test]
fn a_lost_responder_hello_is_followed_by_the_initiator() {
    let rig = wbig();
    let (ini, hello) = Initiator::start(rig.ep_with(I, FOLLOW)).unwrap();
    let (res, _lost) = Responder::accept(rig.ep_with(R, FOLLOW), &hello).unwrap();
    let (mut a, mut b) = handshake(ini.abandon(), res.abandon()).unwrap();
    assert_eq!(a.caught_up(), (0, SLOT));
    assert_eq!(b.caught_up(), (0, 0));
    talk(&mut a, &mut b);
    drop((a, b));
    assert!(in_step(&rig));
}

#[test]
fn a_lost_finished_message_is_healed_by_the_next_handshake() {
    let rig = wbig();
    let (ini, hello) = Initiator::start(rig.ep_with(I, FOLLOW)).unwrap();
    let (res, reply) = Responder::accept(rig.ep_with(R, FOLLOW), &hello).unwrap();
    let (mut si, _lost) = ini.finish(&reply).unwrap();
    // The initiator's session sends into nothing until it ends.
    let _unheard = si.seal(b"nobody hears this").unwrap();
    let (mut a, mut b) = handshake(si.into_endpoint(), res.abandon()).unwrap();
    // The finished message's slot and the record's.
    assert_eq!(b.caught_up(), (frame(17), 2 * SLOT));
    assert_eq!(a.caught_up(), (0, 0));
    talk(&mut a, &mut b);
    drop((a, b));
    assert!(in_step(&rig));
}

#[test]
fn a_sync_response_the_peer_never_applied_is_followed_at_the_next_hello() {
    let rig = wbig();
    let (ei, er) = (rig.ep_with(I, FOLLOW), rig.ep_with(R, FOLLOW));
    // A request that is never completed, as a forged one would be.
    let q = ei.sync_request().unwrap();
    let _unapplied = er.sync_response(&q.to_bytes()).unwrap();
    let (mut a, mut b) = handshake(ei, er).unwrap();
    assert_eq!(a.caught_up(), (0, SLOT));
    assert_eq!(b.caught_up(), (0, 0));
    talk(&mut a, &mut b);
    drop((a, b));
    assert!(in_step(&rig));
}

#[test]
fn a_forged_hello_ahead_of_the_receiver_changes_nothing() {
    let rig = wbig();
    let (_ini, hello) = Initiator::start(rig.ep_with(I, FOLLOW)).unwrap();
    assert_eq!(offsets(&hello), (0, 0));
    let before = snapshot(&rig);
    let mut aims: Vec<(u64, u64)> = (1..=8u64)
        .flat_map(|k| [(SLOT * k, 0), (0, 8 * k), (SLOT * k, 8 * k)])
        .collect();
    // The last slot and the end of the encryption pool the responder holds.
    aims.extend([((1 << 12) - SLOT, 0), (0, 1 << 18)]);
    for (auth, enc) in aims {
        let r = plain(Responder::accept(
            rig.ep_with(R, FOLLOW),
            &with_offsets(&hello, auth, enc),
        ));
        assert!(
            matches!(r, Err(TransportError::Authentication)),
            "({auth}, {enc}): {r:?}"
        );
    }
    assert_eq!(snapshot(&rig), before);

    // The same against the initiator, from a forged responder hello.
    for k in 1..=4u64 {
        let rig = wbig();
        let (ini, hello) = Initiator::start(rig.ep_with(I, FOLLOW)).unwrap();
        let (_res, reply) = Responder::accept(rig.ep_with(R, FOLLOW), &hello).unwrap();
        let (a, e) = offsets(&reply);
        let before = snapshot(&rig);
        let r = plain(ini.finish(&with_offsets(&reply, a + SLOT * k, e + 8 * k)));
        assert!(
            matches!(r, Err(TransportError::Authentication)),
            "{k}: {r:?}"
        );
        assert_eq!(snapshot(&rig), before);
    }
}

#[test]
fn a_hello_already_delivered_is_refused_as_behind_and_changes_nothing() {
    let rig = wbig();
    let (ini, hello) = Initiator::start(rig.ep_with(I, FOLLOW)).unwrap();
    let (res, reply) = Responder::accept(rig.ep_with(R, FOLLOW), &hello).unwrap();
    let (mut a, fin) = ini.finish(&reply).unwrap();
    let b = res.finish(&fin).unwrap();
    // The initiator has moved on, so a replay is behind the responder and ahead of nothing.
    let _lost = a.seal(b"lost").unwrap();
    drop((a, b));
    let before = snapshot(&rig);
    let r = plain(Responder::accept(rig.ep_with(R, FOLLOW), &hello));
    assert!(
        matches!(
            r,
            Err(TransportError::OutOfStep {
                what: "authentication pool",
                ours: 64,
                theirs: 0
            })
        ),
        "{r:?}"
    );
    assert_eq!(snapshot(&rig), before);
}

#[test]
fn a_hello_never_delivered_is_followed_once_and_opens_no_session() {
    let rig = wbig();
    let (mut a, b) = pair(&rig, FOLLOW);
    let _lost = a.seal(b"lost").unwrap();
    let (ei, er) = (a.into_endpoint(), b.into_endpoint());
    // An attacker holds the initiator's next hello back. The initiator gives up and tries again,
    // and that hello is lost too.
    let (ini, held) = Initiator::start(ei).unwrap();
    let (ini, _lost) = Initiator::start(ini.abandon()).unwrap();
    // Delivered late, the held hello is followed.
    let (held_a, held_e) = offsets(&held);
    let (res, _reply) = Responder::accept(er, &held).unwrap();
    assert_eq!(used(&rig, R, IR_AUTH), held_a + SLOT);
    assert_eq!(used(&rig, R, IR_ENC), held_e);
    // Without the finished message, which needs the initiator's key, no session opens.
    let mut fin = vec![b'F', VERSION];
    fin.extend_from_slice(&held[4..20]);
    fin.extend_from_slice(&[0x5a; TAG_LEN]);
    assert!(matches!(
        plain(res.finish(&fin)),
        Err(TransportError::Authentication)
    ));
    // Delivered again, it is behind.
    let before = snapshot(&rig);
    assert!(matches!(
        plain(Responder::accept(rig.ep_with(R, FOLLOW), &held)),
        Err(TransportError::OutOfStep { .. })
    ));
    assert_eq!(snapshot(&rig), before);
    // The next handshake follows the second lost hello on one side and the reply to the held
    // hello on the other.
    let (mut a, mut b) = handshake(ini.abandon(), rig.ep_with(R, FOLLOW)).unwrap();
    assert_eq!(b.caught_up(), (0, SLOT));
    assert_eq!(a.caught_up(), (0, SLOT));
    talk(&mut a, &mut b);
    drop((a, b));
    assert!(in_step(&rig));
}

#[test]
fn a_genuine_hello_further_ahead_than_max_step_is_refused_and_changes_nothing() {
    let step = CatchUp {
        max_step: 64,
        budget: 1 << 20,
    };
    // Encryption: one lost record of 100 bytes is 112 bytes of pad (and one slot).
    let rig = wbig();
    let (mut a, b) = pair(&rig, step);
    let _lost = a.seal(&[1; 100]).unwrap();
    drop(b);
    let (_ini, hello) = Initiator::start(a.into_endpoint()).unwrap();
    let before = snapshot(&rig);
    let r = plain(Responder::accept(rig.ep_with(R, step), &hello));
    assert!(
        matches!(
            r,
            Err(TransportError::CatchUpExceedsPolicy {
                pool: "encryption pool",
                gap: 112,
                max: 64
            })
        ),
        "{r:?}"
    );
    assert_eq!(snapshot(&rig), before);

    // Authentication: three lost empty records are three slots.
    let rig = wbig();
    let (mut a, b) = pair(&rig, step);
    for _ in 0..3 {
        let _lost = a.seal(&[]).unwrap();
    }
    drop(b);
    let (_ini, hello) = Initiator::start(a.into_endpoint()).unwrap();
    let before = snapshot(&rig);
    let r = plain(Responder::accept(rig.ep_with(R, step), &hello));
    assert!(
        matches!(
            r,
            Err(TransportError::CatchUpExceedsPolicy {
                pool: "authentication pool",
                gap: 96,
                max: 64
            })
        ),
        "{r:?}"
    );
    assert_eq!(snapshot(&rig), before);

    // From responder to initiator, at the initiator's finish.
    let rig = wbig();
    let (a, mut b) = pair(&rig, step);
    let _lost = b.seal(&[2; 100]).unwrap();
    let (ini, hello) = Initiator::start(a.into_endpoint()).unwrap();
    let (_res, reply) = Responder::accept(b.into_endpoint(), &hello).unwrap();
    let before = snapshot(&rig);
    let r = plain(ini.finish(&reply));
    assert!(
        matches!(
            r,
            Err(TransportError::CatchUpExceedsPolicy {
                pool: "encryption pool",
                gap: 112,
                max: 64
            })
        ),
        "{r:?}"
    );
    assert_eq!(snapshot(&rig), before);

    // Following nothing: any hello that is ahead is refused.
    let rig = wbig();
    let (mut a, b) = pair(&rig, CatchUp::NONE);
    let _lost = a.seal(&[]).unwrap();
    drop(b);
    let (_ini, hello) = Initiator::start(a.into_endpoint()).unwrap();
    let before = snapshot(&rig);
    let r = plain(Responder::accept(rig.ep_with(R, CatchUp::NONE), &hello));
    assert!(
        matches!(
            r,
            Err(TransportError::CatchUpExceedsPolicy {
                pool: "authentication pool",
                gap: SLOT,
                max: 0
            })
        ),
        "{r:?}"
    );
    assert_eq!(snapshot(&rig), before);
}

/// One lost empty record: a word of pad and a slot.
const LOST_EMPTY: u64 = 8 + SLOT;

/// Two catch-ups of one lost empty record each, on the same pair of endpoints.
fn two_catch_ups(rig: &Rig, cu: CatchUp) -> (Session, Session) {
    let (mut a, mut b) = pair(rig, cu);
    for _ in 0..2 {
        let _lost = a.seal(&[]).unwrap();
        let (x, y) = handshake(a.into_endpoint(), b.into_endpoint()).unwrap();
        assert_eq!(y.caught_up(), (8, SLOT));
        (a, b) = (x, y);
    }
    (a, b)
}

#[test]
fn catch_ups_past_the_budget_are_refused_and_change_nothing() {
    let cu = CatchUp {
        max_step: 1 << 16,
        budget: 100,
    };
    let rig = wbig();
    let (mut a, b) = two_catch_ups(&rig, cu);
    // A third does not fit: 40 bytes, 20 left.
    let _lost = a.seal(&[]).unwrap();
    let (_ini, hello) = Initiator::start(a.into_endpoint()).unwrap();
    let before = snapshot(&rig);
    let r = plain(Responder::accept(b.into_endpoint(), &hello));
    assert!(
        matches!(
            r,
            Err(TransportError::CatchUpBudget {
                gap: LOST_EMPTY,
                left: 20
            })
        ),
        "{r:?}"
    );
    assert_eq!(snapshot(&rig), before);
}

#[test]
fn applying_a_sync_response_makes_the_budget_whole_again() {
    let cu = CatchUp {
        max_step: 1 << 16,
        budget: 100,
    };
    let rig = wbig();
    let (a, b) = two_catch_ups(&rig, cu);
    let (ei, er) = (a.into_endpoint(), b.into_endpoint());
    // The responder asks; the pair is in step, so the answer burns nothing.
    let mut q = er.sync_request().unwrap();
    let answer = ei.sync_response(&q.to_bytes()).unwrap();
    assert!(er.resync(&answer, &mut q, 0).unwrap().was_in_step());
    // Two more catch-ups fit again.
    let (mut a, mut b) = handshake(ei, er).unwrap();
    for _ in 0..2 {
        let _lost = a.seal(&[]).unwrap();
        let (x, y) = handshake(a.into_endpoint(), b.into_endpoint()).unwrap();
        assert_eq!(y.caught_up(), (8, SLOT));
        (a, b) = (x, y);
    }
}

#[test]
fn offsets_off_a_boundary_or_beyond_the_material_are_refused_before_any_is_read() {
    let rig = wbig();
    // The initiator gives up at once: its pools are free for the second part.
    let (ini, hello) = Initiator::start(rig.ep_with(I, FOLLOW)).unwrap();
    drop(ini.abandon());
    let before = snapshot(&rig);
    let accept = |h: &[u8]| plain(Responder::accept(rig.ep_with(R, FOLLOW), h)).map(|_| ());
    // A tag that does not match would fail as `Authentication` had the slot been read.
    for (auth, enc) in [(8, 0), (16, 0), (31, 0), (SLOT, 4), (0, 1), (0, 12)] {
        let r = accept(&with_offsets(&hello, auth, enc));
        assert!(
            matches!(r, Err(TransportError::Malformed)),
            "({auth}, {enc}): {r:?}"
        );
    }
    for (auth, enc) in [
        (1 << 12, 0),
        (0, (1 << 18) + 8),
        (u64::MAX - (SLOT - 1), 0),
        (0, u64::MAX - 7),
    ] {
        let r = accept(&with_offsets(&hello, auth, enc));
        assert!(
            matches!(r, Err(TransportError::ResyncExceedsPool { .. })),
            "({auth}, {enc}): {r:?}"
        );
    }
    assert_eq!(snapshot(&rig), before);

    // The initiator applies the same checks to the responder's hello.
    let (ini, hello) = Initiator::start(rig.ep_with(I, FOLLOW)).unwrap();
    let (_res, reply) = Responder::accept(rig.ep_with(R, FOLLOW), &hello).unwrap();
    let (a, e) = offsets(&reply);
    let before = snapshot(&rig);
    let r = plain(ini.finish(&with_offsets(&reply, a + 8, e)));
    assert!(matches!(r, Err(TransportError::Malformed)), "{r:?}");
    assert_eq!(snapshot(&rig), before);
}

#[test]
fn a_crash_at_any_step_of_a_catch_up_leaves_a_pair_that_heals_without_reuse() {
    for step in [Step::AuthBurned, Step::Burned, Step::Spent] {
        for at_responder in [true, false] {
            let rig = wbig();
            let (mut a, mut b) = pair(&rig, FOLLOW);
            let _lost = a.seal(&[1; 20]).unwrap();
            let _lost = b.seal(&[2; 30]).unwrap();
            let sent_before = sent(&rig);
            let (ini, hello) = Initiator::start(a.into_endpoint()).unwrap();
            let r = if at_responder {
                catch_up_crash::set(step);
                let r = plain(Responder::accept(b.into_endpoint(), &hello)).map(|_| ());
                drop(ini);
                r
            } else {
                let (res, reply) = Responder::accept(b.into_endpoint(), &hello).unwrap();
                catch_up_crash::set(step);
                let r = plain(ini.finish(&reply)).map(|_| ());
                drop(res);
                r
            };
            catch_up_crash::clear();
            let case = format!("{step:?}, at the responder: {at_responder}");
            assert!(
                matches!(r, Err(TransportError::BadEndpoint("injected crash"))),
                "{case}: {r:?}"
            );
            assert!(receivers_not_ahead(&rig), "{case}");
            // Both restart, and the start-up rule applies.
            let (ei, er) = (rig.cold_with(I, FOLLOW), rig.cold_with(R, FOLLOW));
            resync_both(&ei, &er);
            assert!(in_step(&rig), "{case}");
            let (mut a, mut b) = handshake(ei, er).unwrap();
            talk(&mut a, &mut b);
            drop((a, b));
            assert!(in_step(&rig), "{case}");
            let sent_after = sent(&rig);
            assert!(
                sent_before.iter().zip(sent_after).all(|(b, a)| a >= *b),
                "{case}: a send cursor moved back"
            );
        }
    }
}

#[test]
fn a_second_user_moving_a_receive_pool_between_check_and_spend_is_refused() {
    // A witnessed pool admits one handle at a time, so a second user is only possible on
    // unwitnessed pools, which follow nothing: the same checks guard a hello that is in step.
    for tag in [IR_AUTH, IR_ENC] {
        let rig = big();
        let (a, b) = pair(&rig, CatchUp::NONE);
        drop(b);
        let (_ini, hello) = Initiator::start(a.into_endpoint()).unwrap();
        let (at, enc) = offsets(&hello);
        let (d, w) = rig.dirs(R);
        let (dir, wit) = (d.to_path_buf(), w.map(Path::to_path_buf));
        between_check_and_spend::set(move || {
            let p = open_in(&dir, wit.as_deref(), tag);
            if tag == IR_AUTH {
                p.burn_slots_to(at + SLOT).unwrap();
            } else {
                let c = p.stats().unwrap().consumed;
                p.reserve((enc + 8 - c) as usize).unwrap();
            }
        });
        let r = plain(Responder::accept(rig.ep(R), &hello));
        if tag == IR_AUTH {
            assert!(matches!(r, Err(TransportError::Authentication)), "{r:?}");
        } else {
            assert!(
                matches!(
                    r,
                    Err(TransportError::OutOfStep {
                        what: "encryption pool",
                        ours,
                        theirs
                    }) if ours == enc + 8 && theirs == enc
                ),
                "{r:?}"
            );
        }
    }
}

#[test]
fn an_endpoint_given_back_keeps_its_synced_state() {
    let rig = wbig();
    let (ini, _lost) = Initiator::start(rig.ep_with(I, FOLLOW)).unwrap();
    let ei = ini.abandon();
    assert!(ei.is_synced());
    let (ini, hello) = Initiator::start(ei).unwrap();
    let (res, _lost) = Responder::accept(rig.ep_with(R, FOLLOW), &hello).unwrap();
    let er = res.abandon();
    assert!(er.is_synced());
    let (mut a, mut b) = handshake(ini.abandon(), er).unwrap();
    talk(&mut a, &mut b);
}

/// xorshift, for a reproducible schedule. Not secret.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Deliver,
    Lose,
    Forge,
}

fn flip_last(m: &[u8]) -> Vec<u8> {
    let mut m = m.to_vec();
    *m.last_mut().unwrap() ^= 1;
    m
}

/// A randomised run over a channel that loses, forges and replays.
struct Run {
    rig: Rig,
    cu: CatchUp,
    rng: Rng,
    lossy: bool,
    ei: Option<Endpoint>,
    er: Option<Endpoint>,
    old_hellos: Vec<Vec<u8>>,
    sessions: u32,
    restarts: u32,
    caught_up: u64,
}

impl Run {
    fn fate(&mut self) -> Fate {
        if !self.lossy {
            return Fate::Deliver;
        }
        match self.rng.below(8) {
            0 => Fate::Lose,
            1 => Fate::Forge,
            _ => Fate::Deliver,
        }
    }

    fn check(&self) {
        assert!(receivers_not_ahead(&self.rig), "a receiver is ahead");
    }

    /// A party whose endpoint was dropped restarts; both then follow the start-up rule.
    fn restart_if_needed(&mut self) {
        if self.ei.is_some() && self.er.is_some() {
            return;
        }
        let ei = self
            .ei
            .take()
            .unwrap_or_else(|| self.rig.cold_with(I, self.cu));
        let er = self
            .er
            .take()
            .unwrap_or_else(|| self.rig.cold_with(R, self.cu));
        resync_both(&ei, &er);
        self.restarts += 1;
        (self.ei, self.er) = (Some(ei), Some(er));
        self.check();
    }

    /// One handshake, then records, each message meeting its fate.
    fn round(&mut self) {
        self.restart_if_needed();
        let (ini, hello) = Initiator::start(self.ei.take().unwrap()).unwrap();
        // An earlier hello, delivered or not, replayed first.
        if self.lossy && !self.old_hellos.is_empty() && self.rng.below(6) == 0 {
            let i = self.rng.below(self.old_hellos.len() as u64) as usize;
            let old = self.old_hellos[i].clone();
            match plain(Responder::accept(self.er.take().unwrap(), &old)) {
                Ok((res, _)) => self.er = Some(res.abandon()),
                Err(e) => assert!(
                    matches!(e, TransportError::OutOfStep { .. }),
                    "a replayed hello: {e:?}"
                ),
            }
            self.check();
            if self.er.is_none() {
                self.old_hellos.push(hello);
                self.ei = Some(ini.abandon());
                return;
            }
        }
        self.old_hellos.push(hello.clone());
        let (res, reply) = match self.fate() {
            Fate::Lose => {
                self.ei = Some(ini.abandon());
                return;
            }
            Fate::Forge => {
                // A wrong tag, or the right tag on offsets moved ahead of the receiver.
                let forged = if self.rng.below(2) == 0 {
                    flip_last(&hello)
                } else {
                    let (a, e) = offsets(&hello);
                    let k = 1 + self.rng.below(4);
                    with_offsets(&hello, a + SLOT * k, e + 8 * k)
                };
                let before = snapshot(&self.rig);
                let r = plain(Responder::accept(self.er.take().unwrap(), &forged));
                assert!(matches!(r, Err(TransportError::Authentication)), "{r:?}");
                assert_eq!(
                    snapshot(&self.rig),
                    before,
                    "a forged hello changed something"
                );
                self.ei = Some(ini.abandon());
                self.check();
                return;
            }
            Fate::Deliver => Responder::accept(self.er.take().unwrap(), &hello).unwrap(),
        };
        self.check();
        let (mut si, fin) = match self.fate() {
            Fate::Lose => {
                (self.ei, self.er) = (Some(ini.abandon()), Some(res.abandon()));
                return;
            }
            Fate::Forge => {
                let r = plain(ini.finish(&flip_last(&reply)));
                assert!(matches!(r, Err(TransportError::Authentication)), "{r:?}");
                self.er = Some(res.abandon());
                self.check();
                return;
            }
            Fate::Deliver => ini.finish(&reply).unwrap(),
        };
        self.caught_up += si.caught_up().0 + si.caught_up().1;
        self.check();
        let mut sr = match self.fate() {
            Fate::Lose => {
                let _unheard = si.seal(b"into nothing").unwrap();
                (self.ei, self.er) = (Some(si.into_endpoint()), Some(res.abandon()));
                return;
            }
            Fate::Forge => {
                assert!(matches!(
                    plain(res.finish(&flip_last(&fin))),
                    Err(TransportError::Authentication)
                ));
                self.ei = Some(si.into_endpoint());
                self.check();
                return;
            }
            Fate::Deliver => res.finish(&fin).unwrap(),
        };
        self.sessions += 1;
        self.caught_up += sr.caught_up().0 + sr.caught_up().1;
        self.check();
        // Records. A session that failed once is dead in both directions; a direction that lost
        // a record fails at its next delivery.
        let mut dead = [false, false]; // the initiator's session, the responder's
        let mut gap = [false, false]; // towards the responder, towards the initiator
        for _ in 0..self.rng.below(6) {
            let to_responder = self.rng.below(2) == 0;
            let (t, r, d) = if to_responder { (0, 1, 0) } else { (1, 0, 1) };
            if dead[t] {
                continue;
            }
            let n = self.rng.below(120) as usize;
            let m = vec![(n as u8) | 1; n];
            let (tx, rx) = if to_responder {
                (&mut si, &mut sr)
            } else {
                (&mut sr, &mut si)
            };
            let rec = tx.seal(&m).unwrap();
            match self.fate() {
                Fate::Lose => gap[d] = true,
                Fate::Forge => {
                    assert!(rx.open(&flip_last(&rec)).is_err());
                    dead[r] = true;
                }
                Fate::Deliver => {
                    let got = rx.open(&rec);
                    if dead[r] || gap[d] {
                        assert!(got.is_err());
                        dead[r] = true;
                    } else {
                        assert_eq!(got.unwrap(), Opened::Data(m));
                    }
                }
            }
            self.check();
        }
        (self.ei, self.er) = (Some(si.into_endpoint()), Some(sr.into_endpoint()));
    }
}

#[test]
fn a_channel_that_loses_forges_and_replays_never_puts_a_receiver_ahead_and_heals_once_it_stops() {
    for seed in 1..=4u64 {
        let cu = CatchUp {
            max_step: 1 << 14,
            budget: 1 << 18,
        };
        let rig = Rig::witnessed(1 << 20, 1 << 16);
        let mut run = Run {
            ei: Some(rig.ep_with(I, cu)),
            er: Some(rig.ep_with(R, cu)),
            rig,
            cu,
            rng: Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1),
            lossy: true,
            old_hellos: Vec::new(),
            sessions: 0,
            restarts: 0,
            caught_up: 0,
        };
        for _ in 0..40 {
            run.round();
        }
        assert!(run.caught_up > 0, "seed {seed}: nothing was followed");
        assert!(run.restarts > 0, "seed {seed}: no failure needed a restart");
        // Once the channel stops losing, the next handshake heals the pair without a resync. A
        // record lost each way first makes sure there is something to follow.
        run.lossy = false;
        run.restart_if_needed();
        let (mut a, mut b) = handshake(run.ei.take().unwrap(), run.er.take().unwrap()).unwrap();
        let _lost = a.seal(b"lost").unwrap();
        let _lost = b.seal(b"lost").unwrap();
        (run.ei, run.er) = (Some(a.into_endpoint()), Some(b.into_endpoint()));
        let (restarts, sessions, followed) = (run.restarts, run.sessions, run.caught_up);
        run.round();
        assert_eq!(run.restarts, restarts, "seed {seed}");
        assert_eq!(run.sessions, sessions + 1, "seed {seed}");
        assert_eq!(
            run.caught_up,
            followed + 2 * (frame(4) + SLOT),
            "seed {seed}"
        );
        let (mut a, mut b) = handshake(run.ei.take().unwrap(), run.er.take().unwrap()).unwrap();
        talk(&mut a, &mut b);
        drop((a, b));
        assert!(in_step(&run.rig), "seed {seed}");
    }
}

/// A copy of every file in a pool directory, its witness left out.
fn backup(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            let b = std::fs::read(&p).unwrap();
            (p, b)
        })
        .collect()
}

fn restore(saved: &[(PathBuf, Vec<u8>)]) {
    for (p, b) in saved {
        std::fs::write(p, b).unwrap();
    }
}

#[test]
fn following_needs_every_pool_witnessed() {
    // Unwitnessed pools: refused, unless the endpoint follows nothing.
    let rig = big();
    let r = rig.endpoint(I, FOLLOW);
    assert!(matches!(r, Err(TransportError::BadEndpoint(_))), "{r:?}");
    rig.endpoint(I, CatchUp::NONE).unwrap();
    // One unwitnessed pool among witnessed ones is enough.
    let w = wbig();
    let d = tempfile::tempdir().unwrap();
    let plain = Pool::create(
        d.path(),
        PoolId([9; 16]),
        Purpose::Encryption,
        Provenance::ProvisionedShared,
        &fixture(9, 64),
        Witnessing::Unwitnessed,
    )
    .unwrap();
    let r = Endpoint::new_unwitnessed(
        IT,
        I,
        plain,
        w.pool(I, IR_AUTH),
        w.pool(I, RI_ENC),
        w.pool(I, RI_AUTH),
        FOLLOW,
    );
    assert!(matches!(r, Err(TransportError::BadEndpoint(_))), "{r:?}");
    w.endpoint(I, FOLLOW).unwrap();
}

#[test]
fn an_endpoint_refuses_any_unwitnessed_pool_and_claims_and_spends_nothing() {
    // All four unwitnessed: the first is named.
    let rig = big();
    let p = |t| rig.pool(I, t);
    let r = Endpoint::new(
        IT,
        I,
        p(IR_ENC),
        p(IR_AUTH),
        p(RI_ENC),
        p(RI_AUTH),
        CatchUp::NONE,
    );
    assert!(
        matches!(
            r,
            Err(TransportError::Unwitnessed {
                pool: "send encryption"
            })
        ),
        "{r:?}"
    );
    // One unwitnessed pool in each of the four places among witnessed ones, with and without
    // following.
    for cu in [CatchUp::NONE, FOLLOW] {
        for (k, name) in POOL_NAMES.into_iter().enumerate() {
            let w = wbig();
            let mut pools = TAGS
                .iter()
                .enumerate()
                .map(|(i, &t)| if i == k { rig.pool(I, t) } else { w.pool(I, t) });
            let mut next = || pools.next().unwrap();
            let r = Endpoint::new(IT, I, next(), next(), next(), next(), cu);
            assert!(
                matches!(r, Err(TransportError::Unwitnessed { pool }) if pool == name),
                "{r:?}"
            );
            // Nothing was claimed or spent: the witnessed lane opens, at zero.
            let ep = w.endpoint(I, cu).unwrap();
            assert_eq!(
                ep.cursors().unwrap(),
                crate::Cursors {
                    send_enc: 0,
                    send_auth: 0,
                    recv_enc: 0,
                    recv_auth: 0
                }
            );
        }
    }
    // The unwitnessed pools were not claimed either.
    rig.endpoint(I, CatchUp::NONE).unwrap();
}

#[test]
fn an_unwitnessed_endpoint_given_back_must_resync_before_its_next_handshake() {
    let rig = big();
    let (ini, hello) = Initiator::start(rig.ep(I)).unwrap();
    let ei = ini.abandon();
    assert!(!ei.is_synced());
    assert!(matches!(
        plain(Initiator::start(ei)),
        Err(TransportError::NotSynced)
    ));
    let (res, _reply) = Responder::accept(rig.ep(R), &hello).unwrap();
    let er = res.abandon();
    assert!(!er.is_synced());
    assert!(matches!(
        plain(Responder::accept(er, &hello)),
        Err(TransportError::NotSynced)
    ));
}

#[test]
fn a_rollback_between_start_and_finish_is_refused_before_anything_is_spent() {
    let rig = wbig();
    let saved = backup(rig.di.path());
    let (ini, hello) = Initiator::start(rig.ep_with(I, FOLLOW)).unwrap();
    let (_res, reply) = Responder::accept(rig.ep_with(R, FOLLOW), &hello).unwrap();
    restore(&saved);
    let r = plain(ini.finish(&reply));
    assert!(matches!(r, Err(TransportError::NotSynced)), "{r:?}");
}

/// The pair has exchanged a session; the responder's pool files are copied; one record each way
/// follows; then the copy is put back under the responder's live endpoint. The responder's copies
/// of the initiator's pools are now behind, as after a loss, and its own send pools are behind
/// what it has used.
fn roll_back_the_responder(rig: &Rig, cu: CatchUp) -> (Endpoint, Endpoint) {
    let (a, b) = pair(rig, cu);
    let saved = backup(rig.dr.path());
    let (mut a, mut b) = handshake(a.into_endpoint(), b.into_endpoint()).unwrap();
    b.open(&a.seal(b"to the responder").unwrap()).unwrap();
    a.open(&b.seal(b"to the initiator").unwrap()).unwrap();
    let (ei, er) = (a.into_endpoint(), b.into_endpoint());
    restore(&saved);
    (ei, er)
}

#[test]
fn a_witnessed_responder_rolled_back_under_a_live_endpoint_spends_nothing() {
    let rig = wbig();
    let (ei, er) = roll_back_the_responder(&rig, FOLLOW);
    let (_ini, hello) = Initiator::start(ei).unwrap();
    let r = plain(Responder::accept(er, &hello));
    assert!(matches!(r, Err(TransportError::NotSynced)), "{r:?}");
}

#[test]
fn an_unwitnessed_responder_rolled_back_under_a_live_endpoint_refuses_before_spending() {
    let rig = big();
    let (ei, er) = roll_back_the_responder(&rig, CatchUp::NONE);
    let sent_before = (used(&rig, R, RI_ENC), used(&rig, R, RI_AUTH));
    let (_ini, hello) = Initiator::start(ei).unwrap();
    let r = plain(Responder::accept(er, &hello));
    assert!(
        matches!(r, Err(TransportError::CatchUpExceedsPolicy { .. })),
        "{r:?}"
    );
    assert_eq!((used(&rig, R, RI_ENC), used(&rig, R, RI_AUTH)), sent_before);
}

#[test]
fn a_gap_of_exactly_max_step_and_exactly_the_budget_left_is_followed() {
    let cu = CatchUp {
        max_step: SLOT,
        budget: LOST_EMPTY,
    };
    let rig = wbig();
    let (mut a, b) = pair(&rig, cu);
    // One lost empty record: a slot (`max_step`) and a word, the whole budget.
    let _lost = a.seal(&[]).unwrap();
    let (mut a, b) = handshake(a.into_endpoint(), b.into_endpoint()).unwrap();
    assert_eq!(b.caught_up(), (8, SLOT));
    let _lost = a.seal(&[]).unwrap();
    let (_ini, hello) = Initiator::start(a.into_endpoint()).unwrap();
    let r = plain(Responder::accept(b.into_endpoint(), &hello));
    assert!(
        matches!(
            r,
            Err(TransportError::CatchUpBudget {
                gap: LOST_EMPTY,
                left: 0
            })
        ),
        "{r:?}"
    );
}

#[test]
fn a_hello_at_a_receive_pool_with_no_slot_left_reports_exhaustion() {
    // Two slots: the initiator's hello and finished message take both.
    let rig = Rig::new(1 << 10, 64);
    drop(rig.connect());
    // The initiator's pool is replenished; the responder's copy is not yet.
    rig.pool(I, IR_AUTH)
        .replenish(64, &fixture(IR_AUTH, 128)[64..])
        .unwrap();
    let (_ini, hello) = Initiator::start(rig.ep(I)).unwrap();
    let r = plain(Responder::accept(rig.ep(R), &hello));
    assert!(
        matches!(
            r,
            Err(TransportError::Entropy(EntropyError::Exhausted {
                remaining: 0,
                requested: 32
            }))
        ),
        "{r:?}"
    );
}

#[test]
fn burning_to_a_target_off_a_word_short_of_the_end_is_refused() {
    let rig = big();
    let p = rig.pool(R, IR_ENC);
    let r = burn_to(&p, "encryption pool", 4);
    assert!(
        matches!(r, Err(TransportError::Misaligned { gap: 4, .. })),
        "{r:?}"
    );
    assert_eq!(p.stats().unwrap().consumed, 0);
}
