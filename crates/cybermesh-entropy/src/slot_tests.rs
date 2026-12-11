//! Pools used in authentication slots (`docs/trust-fabric/design-auth-slots.md`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;

const ID: PoolId = PoolId([5; 16]);

fn material(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8 + 1).collect()
}

fn create(dir: &Path, bytes: &[u8], witnessing: Witnessing<'_>) -> Result<Pool, EntropyError> {
    Pool::create(
        dir,
        ID,
        Purpose::SlottedAuthentication,
        Provenance::ProvisionedShared,
        bytes,
        witnessing,
    )
}

fn pool(dir: &Path, n: usize) -> Pool {
    create(dir, &material(n), Witnessing::Unwitnessed).unwrap()
}

fn consumed(p: &Pool) -> u64 {
    p.stats().unwrap().consumed
}

#[test]
fn a_slot_is_a_key_half_and_a_pad_half_taken_once() {
    let d = tempfile::tempdir().unwrap();
    let p = pool(d.path(), 96);
    let peeked = p.peek_slot(0).unwrap();
    assert_eq!(consumed(&p), 0);
    let a = p.reserve_slot().unwrap();
    assert_eq!((a.offset(), a.as_bytes()), (0, &peeked[..]));
    let (key, pad) = a.into_halves();
    assert_eq!((key.offset(), key.as_bytes()), (0, &material(96)[..16]));
    assert_eq!((pad.offset(), pad.as_bytes()), (16, &material(96)[16..32]));
    assert_eq!(key.purpose(), Purpose::Authentication);
    assert_eq!(p.reserve_slot().unwrap().offset(), 32);
    assert!(matches!(
        p.peek_slot(0),
        Err(EntropyError::AlreadySpent { .. })
    ));
    p.reserve_slot().unwrap();
    assert!(matches!(
        p.reserve_slot(),
        Err(EntropyError::Exhausted {
            remaining: 0,
            requested: 32
        })
    ));
    assert!(matches!(p.peek_slot(96), Err(EntropyError::OutOfRange)));
}

#[test]
fn a_slotted_pool_offers_no_other_layout() {
    let d = tempfile::tempdir().unwrap();
    let p = pool(d.path(), 96);
    assert!(matches!(p.reserve(16), Err(EntropyError::SlottedPool)));
    assert!(matches!(p.reserve(32), Err(EntropyError::SlottedPool)));
    assert!(matches!(
        p.peek_unspent(0, 32),
        Err(EntropyError::SlottedPool)
    ));
    for off in [1, 8, 16, 31, 33] {
        assert!(matches!(p.peek_slot(off), Err(EntropyError::OffBoundary(o)) if o == off));
        assert!(matches!(
            p.burn_slots_to(off),
            Err(EntropyError::OffBoundary(_))
        ));
    }
    assert_eq!(consumed(&p), 0);

    let d = tempfile::tempdir().unwrap();
    let plain = Pool::create(
        d.path(),
        ID,
        Purpose::Authentication,
        Provenance::ProvisionedShared,
        &material(96),
        Witnessing::Unwitnessed,
    )
    .unwrap();
    assert!(matches!(
        plain.reserve_slot(),
        Err(EntropyError::NotSlotted)
    ));
    assert!(matches!(plain.peek_slot(0), Err(EntropyError::NotSlotted)));
    assert!(matches!(
        plain.burn_slots_to(32),
        Err(EntropyError::NotSlotted)
    ));
}

#[test]
fn only_whole_slots_of_material_are_accepted_or_counted() {
    let d = tempfile::tempdir().unwrap();
    assert!(matches!(
        create(d.path(), &material(100), Witnessing::Unwitnessed),
        Err(EntropyError::InvalidLength)
    ));
    let p = pool(d.path(), 64);
    assert!(matches!(
        p.replenish(64, &material(40)),
        Err(EntropyError::InvalidLength)
    ));
    drop(p);
    // A torn replenishment leaves part of a slot at the end: it is not counted.
    let (file, _) = paths(d.path(), ID);
    let mut f = OpenOptions::new().append(true).open(file).unwrap();
    f.write_all(&material(20)).unwrap();
    let p = Pool::open(d.path(), ID, Witnessing::Unwitnessed).unwrap();
    assert_eq!(p.stats().unwrap().capacity, 64);
    // Bytes that are not the start of the next batch stay until they are discarded; then the new
    // material starts at a slot boundary, whole.
    assert!(matches!(
        p.replenish(64, &material(64)[32..]),
        Err(EntropyError::UncommittedTail { len: 20 })
    ));
    assert_eq!(p.discard_uncommitted().unwrap(), 20);
    p.replenish(64, &material(64)[32..]).unwrap();
    assert_eq!(p.stats().unwrap().capacity, 96);
    p.burn_slots_to(64).unwrap();
    assert_eq!(p.reserve_slot().unwrap().as_bytes(), &material(64)[32..]);
}

#[test]
fn a_replenishment_that_fails_part_way_leaves_nothing_behind() {
    for purpose in [Purpose::SlottedAuthentication, Purpose::Encryption] {
        let d = tempfile::tempdir().unwrap();
        let p = Pool::create(
            d.path(),
            ID,
            purpose,
            Provenance::ProvisionedShared,
            &material(64),
            Witnessing::Unwitnessed,
        )
        .unwrap();
        let more = &material(192)[64..];
        p.crash_next(Crash::ErrorInBatch);
        assert!(matches!(p.replenish(64, more), Err(EntropyError::Injected)));
        assert_eq!(p.stats().unwrap().capacity, 64);
        p.replenish(64, more).unwrap();
        assert_eq!(p.stats().unwrap().capacity, 192);
        let (file, _) = paths(d.path(), ID);
        assert_eq!(
            std::fs::read(file).unwrap()[HEADER_LEN as usize..],
            material(192)[..]
        );
    }
}

#[test]
fn a_crash_between_the_witness_and_the_cursor_of_a_burn_still_burns() {
    let (d, w) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let witness = FileWitness::open_on_pool_file_system(w.path()).unwrap();
    let on = Witnessing::Witnessed {
        witness: &witness,
        lease: 1,
    };
    let p = create(d.path(), &material(160), on).unwrap();
    p.crash_after_witness
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(p.burn_slots_to(96), Err(EntropyError::Injected)));
    drop(p);
    let p = Pool::open(d.path(), ID, on).unwrap();
    assert_eq!((consumed(&p), p.restores_detected()), (96, 0));
}

#[test]
fn a_slot_with_a_zero_half_reads_as_erased() {
    for zeroed in [0..16usize, 16..32] {
        let d = tempfile::tempdir().unwrap();
        let mut bytes = material(64);
        bytes[zeroed].fill(0);
        let p = create(d.path(), &bytes, Witnessing::Unwitnessed).unwrap();
        assert!(matches!(p.peek_slot(0), Err(EntropyError::Burned)));
        assert!(matches!(p.reserve_slot(), Err(EntropyError::Burned)));
        assert_eq!(consumed(&p), 32);
    }
}

#[test]
fn burning_forward_erases_and_never_moves_back() {
    let d = tempfile::tempdir().unwrap();
    let p = pool(d.path(), 160);
    p.burn_slots_to(96).unwrap();
    p.burn_slots_to(32).unwrap();
    assert_eq!(consumed(&p), 96);
    assert!(matches!(
        p.burn_slots_to(192),
        Err(EntropyError::OutOfRange)
    ));
    assert_eq!(p.reserve_slot().unwrap().offset(), 96);
    let (file, _) = paths(d.path(), ID);
    let on_disk = std::fs::read(file).unwrap();
    assert!(
        on_disk[HEADER_LEN as usize..][..128]
            .iter()
            .all(|&b| b == 0)
    );
}

#[test]
fn a_cursor_off_a_boundary_is_refused() {
    let d = tempfile::tempdir().unwrap();
    drop(pool(d.path(), 96));
    let (_, file) = paths(d.path(), ID);
    let mut f = OpenOptions::new().write(true).open(file).unwrap();
    f.write_all(&encode_record(
        ID,
        Record {
            seq: 0,
            cursor: 16,
            committed: 96,
        },
    ))
    .unwrap();
    assert!(matches!(
        Pool::open(d.path(), ID, Witnessing::Unwitnessed),
        Err(EntropyError::Corrupt("cursor off a slot boundary"))
    ));
}

#[test]
fn a_witness_floor_stays_on_a_slot_boundary_whatever_the_lease() {
    for lease in [1u64, 7, 40, 48, 100, 4096] {
        let (d, w) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let witness = FileWitness::open_on_pool_file_system(w.path()).unwrap();
        let on = Witnessing::Witnessed {
            witness: &witness,
            lease,
        };
        let p = create(d.path(), &material(320), on).unwrap();
        p.reserve_slot().unwrap();
        assert_eq!(p.witness_floor().unwrap() % 32, 0, "lease {lease}");
        p.burn_slots_to(96).unwrap();
        let floor = p.witness_floor().unwrap();
        assert!(
            floor >= 96 && floor.is_multiple_of(32),
            "lease {lease}: {floor}"
        );
        drop(p);
        // Reopening burns to the floor and carries on from a boundary.
        let p = Pool::open(d.path(), ID, on).unwrap();
        assert_eq!(consumed(&p), floor);
        if floor < 320 {
            assert_eq!(p.reserve_slot().unwrap().offset(), floor);
        }
    }
}
