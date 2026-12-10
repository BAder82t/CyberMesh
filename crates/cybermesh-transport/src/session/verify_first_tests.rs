//! A message that does not verify spends nothing on the side that receives it
//! (`docs/trust-fabric/design-peer-sync.md`, section 2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::path::Path;

use super::tests::{IR_AUTH, IR_ENC, RI_AUTH, RI_ENC, Rig, big, open};
use super::*;
use cybermesh_entropy::EntropyError;

fn used(dir: &Path, tag: u8) -> u64 {
    open(dir, tag).stats().unwrap().consumed
}

fn all(dir: &Path) -> [u64; 4] {
    [IR_ENC, IR_AUTH, RI_ENC, RI_AUTH].map(|t| used(dir, t))
}

fn flip_last(m: &[u8]) -> Vec<u8> {
    let mut m = m.to_vec();
    *m.last_mut().unwrap() ^= 1;
    m
}

/// A record nobody sent: a well-formed header for `session` and junk after it.
fn invented_record(session: &Session, dir: u8, seq: u64) -> Vec<u8> {
    let mut r = vec![VERSION];
    r.extend_from_slice(&session.id());
    r.push(dir);
    r.extend_from_slice(&seq.to_be_bytes());
    r.extend_from_slice(&(MIN_FRAME as u32).to_be_bytes());
    r.extend_from_slice(&[0x5a; MIN_FRAME + TAG_LEN]);
    r
}

fn forged<T: core::fmt::Debug, E: Into<TransportError>>(r: Result<T, E>) {
    let r = r.map_err(Into::into);
    assert!(matches!(r, Err(TransportError::Authentication)), "{r:?}");
}

#[test]
fn a_forged_initiator_hello_spends_nothing_on_the_responder() {
    let rig = big();
    let (_i, hello) = Initiator::start(rig.ep(Role::Initiator)).unwrap();
    // `rig.ep` opens the gate by hand; it stands for a party that has resynced in between.
    for _ in 0..20 {
        forged(Responder::accept(
            rig.ep(Role::Responder),
            &flip_last(&hello),
        ));
    }
    assert_eq!(all(rig.dr.path()), [0; 4]);
    // The genuine hello is still acceptable afterwards.
    Responder::accept(rig.ep(Role::Responder), &hello).unwrap();
}

#[test]
fn a_forged_responder_hello_spends_nothing_of_the_initiators_receive_pools() {
    let rig = big();
    let (ini, hello) = Initiator::start(rig.ep(Role::Initiator)).unwrap();
    let (_r, reply) = Responder::accept(rig.ep(Role::Responder), &hello).unwrap();
    let before = all(rig.di.path());
    forged(ini.finish(&flip_last(&reply)));
    assert_eq!(all(rig.di.path()), before);
    assert_eq!(used(rig.di.path(), RI_AUTH), 0);
}

#[test]
fn a_forged_finished_message_spends_nothing_on_the_responder() {
    let rig = big();
    let (ini, hello) = Initiator::start(rig.ep(Role::Initiator)).unwrap();
    let (res, reply) = Responder::accept(rig.ep(Role::Responder), &hello).unwrap();
    let (_s, fin) = ini.finish(&reply).unwrap();
    let before = all(rig.dr.path());
    forged(res.finish(&flip_last(&fin)));
    assert_eq!(all(rig.dr.path()), before);
}

#[test]
fn an_invented_record_ends_the_session_but_leaves_the_pair_in_step() {
    let rig = big();
    let (a, mut b) = rig.connect();
    let before = all(rig.dr.path());
    forged(b.open(&invented_record(&b, 0, 0)));
    assert_eq!(all(rig.dr.path()), before);
    assert!(matches!(b.open(&[]), Err(TransportError::Terminated)));
    // No resync: the same pools start a new session at once.
    let (ini, hello) = Initiator::start(a.into_endpoint()).unwrap();
    let (res, reply) = Responder::accept(b.into_endpoint(), &hello).unwrap();
    let (mut a, fin) = ini.finish(&reply).unwrap();
    let mut b = res.finish(&fin).unwrap();
    assert_eq!(
        b.open(&a.seal(b"after").unwrap()).unwrap(),
        Opened::Data(b"after".to_vec())
    );
}

#[test]
fn an_altered_record_leaves_the_receiver_behind_and_resync_heals() {
    let rig = big();
    let (mut a, mut b) = rig.connect();
    let rec = a.seal(b"lost to an attacker").unwrap();
    let before = all(rig.dr.path());
    forged(b.open(&flip_last(&rec)));
    assert_eq!(all(rig.dr.path()), before);
    // The sender is the one ahead, never the receiver.
    assert!(used(rig.di.path(), IR_AUTH) > used(rig.dr.path(), IR_AUTH));
    assert!(used(rig.di.path(), IR_ENC) > used(rig.dr.path(), IR_ENC));
    let (a, b) = (a.into_endpoint(), b.into_endpoint());
    let mut q = b.sync_request().unwrap();
    let response = a.sync_response(&q.to_bytes()).unwrap();
    b.resync(&response, &mut q, 1 << 16).unwrap();
    let mut q = a.sync_request().unwrap();
    let response = b.sync_response(&q.to_bytes()).unwrap();
    a.resync(&response, &mut q, 1 << 16).unwrap();
    let (ini, hello) = Initiator::start(a).unwrap();
    let (res, reply) = Responder::accept(b, &hello).unwrap();
    let (_s, fin) = ini.finish(&reply).unwrap();
    res.finish(&fin).unwrap();
}

#[test]
fn a_change_anywhere_in_a_hello_spends_nothing() {
    let rig = big();
    let (_i, hello) = Initiator::start(rig.ep(Role::Initiator)).unwrap();
    // The session id: authenticated, and not compared with anything before the tag.
    let mut m = hello.clone();
    m[4] ^= 1;
    forged(Responder::accept(rig.ep(Role::Responder), &m));
    assert_eq!(all(rig.dr.path()), [0; 4]);
}

/// A second user of the receive pool moves its cursor after the check: the bytes then spent are
/// not the ones that were checked, and the second verification must refuse.
fn steal_receive_authentication(dir: &Path) {
    let dir = dir.to_path_buf();
    between_check_and_spend::set(move || {
        open(&dir, IR_AUTH).reserve_slot().unwrap();
    });
}

#[test]
fn a_hello_is_verified_again_on_the_bytes_actually_spent() {
    let rig = big();
    let (_i, hello) = Initiator::start(rig.ep(Role::Initiator)).unwrap();
    let ep = rig.ep(Role::Responder);
    steal_receive_authentication(rig.dr.path());
    forged(Responder::accept(ep, &hello));
}

#[test]
fn a_record_is_verified_again_on_the_bytes_actually_spent() {
    let rig = big();
    let (mut a, mut b) = rig.connect();
    let rec = a.seal(b"genuine").unwrap();
    steal_receive_authentication(rig.dr.path());
    forged(b.open(&rec));
}

#[test]
fn an_exhausted_receive_pool_is_reported_as_exhaustion() {
    let rig = Rig::new(1 << 10, 64);
    let ep = rig.ep(Role::Responder);
    open(rig.dr.path(), IR_AUTH).burn_slots_to(64).unwrap();
    // The finished message and records read the next slot this way.
    let r = peek_next_slot(&ep.recv_auth).map(|_| ());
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
