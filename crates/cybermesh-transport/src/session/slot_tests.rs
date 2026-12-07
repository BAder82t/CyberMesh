//! Authentication material is used in slots with one role per half
//! (`docs/trust-fabric/design-auth-slots.md`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::tests::{IR_AUTH, IT, RI_AUTH, Rig, big, fixture, open};
use super::*;
use cybermesh_entropy::{PoolId, Provenance, Witnessing};
use cybermesh_trust::mac::tag_one_time;

/// The bytes of slot `n` of an authentication pool of `big()`.
fn slot(tag: u8, n: usize) -> [u8; AUTH_SLOT_LEN] {
    fixture(tag, 1 << 12)[n * AUTH_SLOT_LEN..(n + 1) * AUTH_SLOT_LEN]
        .try_into()
        .unwrap()
}

/// The tag under the key half of `key` and the pad half of `pad`.
fn expected(key: [u8; AUTH_SLOT_LEN], pad: [u8; AUTH_SLOT_LEN], msg: &[u8]) -> [u8; TAG_LEN] {
    let mut m = key;
    m[TAG_LEN..].copy_from_slice(&pad[TAG_LEN..]);
    tag_one_time(&m, msg).unwrap().to_bytes()
}

#[test]
fn every_message_takes_one_slot_and_pads_come_from_pad_halves_only() {
    let rig = big();
    let (ini, hello) = Initiator::start(rig.ep(Role::Initiator)).unwrap();
    let (res, reply) = Responder::accept(rig.ep(Role::Responder), &hello).unwrap();
    let (mut a, fin) = ini.finish(&reply).unwrap();
    let mut b = res.finish(&fin).unwrap();
    let rec = a.seal(b"x").unwrap();
    b.open(&rec).unwrap();
    let back = b.seal(b"y").unwrap();
    a.open(&back).unwrap();

    let ir = |n| slot(IR_AUTH, n);
    let ri = |n| slot(RI_AUTH, n);
    let m = tagged(DOM_HELLO, &[&hello[..HELLO_BODY]]);
    assert_eq!(hello[HELLO_BODY..], expected(ir(0), ir(0), &m));
    let m = tagged(DOM_HELLO, &[&reply[..HELLO_BODY], &hello]);
    assert_eq!(reply[HELLO_BODY..], expected(ri(0), ri(0), &m));
    let m = tagged(DOM_FINISHED, &[&hello, &reply]);
    assert_eq!(fin[FINISHED_BODY..], expected(ir(0), ir(1), &m));
    let (signed, tag) = rec.split_at(rec.len() - TAG_LEN);
    assert_eq!(tag, expected(ir(0), ir(2), &tagged(DOM_RECORD, &[signed])));
    let (signed, tag) = back.split_at(back.len() - TAG_LEN);
    assert_eq!(tag, expected(ri(0), ri(1), &tagged(DOM_RECORD, &[signed])));

    for (dir, tag, used) in [
        (rig.di.path(), IR_AUTH, 96),
        (rig.dr.path(), IR_AUTH, 96),
        (rig.di.path(), RI_AUTH, 64),
        (rig.dr.path(), RI_AUTH, 64),
    ] {
        assert_eq!(open(dir, tag).stats().unwrap().consumed, used);
    }
}

#[test]
fn an_authentication_pool_without_slots_is_refused() {
    let rig = big();
    let d = tempfile::tempdir().unwrap();
    let plain = || {
        Pool::create(
            d.path(),
            PoolId([77; 16]),
            Purpose::Authentication,
            Provenance::ProvisionedShared,
            &fixture(77, 64),
            Witnessing::Unwitnessed,
        )
    };
    let r = Endpoint::new(
        IT,
        Role::Initiator,
        open(rig.di.path(), super::tests::IR_ENC),
        plain().unwrap(),
        open(rig.di.path(), super::tests::RI_ENC),
        open(rig.di.path(), RI_AUTH),
        CatchUp::NONE,
    );
    assert!(matches!(r, Err(TransportError::BadEndpoint(_))), "{r:?}");
}

#[test]
fn sealing_without_a_free_slot_spends_nothing() {
    // Two slots: the initiator's hello and finished message take both.
    let rig = Rig::new(1 << 10, 64);
    let (mut a, _b) = rig.connect();
    assert!(matches!(a.seal(b"x"), Err(TransportError::KeyExhausted)));
    assert_eq!(a.remaining_to_send().unwrap(), (1 << 10, 0));
}
