//! Unslotted pools in whole 8-byte words (`docs/trust-fabric/design-erased-words.md`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::collections::BTreeSet;

const ID: PoolId = PoolId([4; 16]);
const UNSLOTTED: [Purpose; 3] = [Purpose::Encryption, Purpose::Authentication, Purpose::Local];

/// Material with no zero byte, so any zero a pool hands out was erased. Test fixture only; NOT
/// secret randomness.
fn material(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 255) as u8 + 1).collect()
}

fn create(dir: &Path, purpose: Purpose, n: usize) -> Result<Pool, EntropyError> {
    Pool::create(
        dir,
        ID,
        purpose,
        Provenance::ProvisionedShared,
        &material(n),
        Witnessing::Unwitnessed,
    )
}

fn open(dir: &Path) -> Pool {
    Pool::open(dir, ID, Witnessing::Unwitnessed).unwrap()
}

fn consumed(p: &Pool) -> u64 {
    p.stats().unwrap().consumed
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

/// Put a copy back in place, as a restore of that one file would.
fn put(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn a_reservation_that_starts_in_erased_bytes_is_refused_however_it_is_cut() {
    let d = tempfile::tempdir().unwrap();
    let p = create(d.path(), Purpose::Encryption, 64).unwrap();
    let (_, cf) = paths(d.path(), ID);
    let old = read(&cf);
    p.reserve(16).unwrap();
    drop(p);
    put(&cf, &old);
    let p = open(d.path());
    assert!(matches!(p.reserve(8), Err(EntropyError::Burned)));
    // [8, 16) erased, [16, 24) fresh: refused, not issued with eight zero bytes in it.
    assert!(matches!(p.reserve(16), Err(EntropyError::Burned)));
    let r = p.reserve(8).unwrap();
    assert_eq!(r.offset(), 24);
    assert_eq!(r.as_bytes(), &material(64)[24..32]);
}

#[test]
fn after_any_rollback_of_the_cursor_file_nothing_issued_holds_a_spent_byte() {
    for purpose in UNSLOTTED {
        let d = tempfile::tempdir().unwrap();
        let p = create(d.path(), purpose, 256).unwrap();
        let (pf, cf) = paths(d.path(), ID);
        // History: cursor 0, 8, 24, 48, 56, 88; a copy of the cursor file at each.
        let mut copies = vec![(0u64, read(&cf))];
        for len in [8usize, 16, 24, 8, 32] {
            let r = p.reserve(len).unwrap();
            copies.push((r.offset() + len as u64, read(&cf)));
        }
        drop(p);
        let reached = 88u64;
        let pool_file = read(&pf);
        for (at, copy) in &copies {
            for len in (8..=64).step_by(8) {
                let ctx = format!("{purpose:?} back to {at}, reserving {len}");
                put(&pf, &pool_file);
                put(&cf, copy);
                let p = open(d.path());
                assert_eq!(consumed(&p), *at, "{ctx}");
                for o in (*at..reached).step_by(8) {
                    assert!(
                        matches!(p.peek_unspent(o, 16), Err(EntropyError::Burned)),
                        "{ctx}: peek at {o}"
                    );
                }
                loop {
                    match p.reserve(len) {
                        Ok(r) => {
                            assert!(r.offset() >= reached, "{ctx}: issued at {}", r.offset());
                            assert!(!r.as_bytes().contains(&0), "{ctx}: erased bytes issued");
                            break;
                        }
                        Err(EntropyError::Burned) => {}
                        Err(e) => panic!("{ctx}: {e}"),
                    }
                }
            }
        }
    }
}

/// Random reservations, peeks, restarts, copies of the cursor file and restores of it alone,
/// also under an open handle: nothing is issued twice, and nothing issued or read holds an erased
/// byte.
#[test]
fn random_rollbacks_of_the_cursor_file_never_issue_a_byte_twice_or_an_erased_byte() {
    for seed in 1..41u64 {
        let mut s = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut rnd = move |n: u64| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s % n
        };
        let purpose = UNSLOTTED[seed as usize % 3];
        let d = tempfile::tempdir().unwrap();
        let (_, cf) = paths(d.path(), ID);
        let mut pool = Some(create(d.path(), purpose, 1 << 12).unwrap());
        let mut copies = vec![read(&cf)];
        let mut issued = BTreeSet::new();
        for _ in 0..60 {
            let p = pool.get_or_insert_with(|| open(d.path()));
            match rnd(8) {
                0 => copies.push(read(&cf)),
                1 => {
                    if rnd(2) == 0 {
                        pool = None;
                    }
                    let i = rnd(copies.len() as u64) as usize;
                    put(&cf, &copies[i]);
                }
                2 => pool = None,
                3 => {
                    let at = consumed(p) + 8 * rnd(8);
                    match p.peek_unspent(at, 8 * (1 + rnd(4) as usize)) {
                        Ok(b) => assert!(!b.contains(&0), "seed {seed}: erased bytes read"),
                        Err(EntropyError::Burned | EntropyError::OutOfRange) => {}
                        Err(e) => panic!("seed {seed}: {e}"),
                    }
                }
                _ => match p.reserve(8 * (1 + rnd(8) as usize)) {
                    Ok(r) => {
                        assert!(
                            !r.as_bytes().contains(&0),
                            "seed {seed}: erased bytes issued"
                        );
                        for o in r.offset()..r.offset() + r.len() as u64 {
                            assert!(issued.insert(o), "seed {seed}: offset {o} twice");
                        }
                    }
                    Err(EntropyError::Burned | EntropyError::Exhausted { .. }) => {}
                    Err(e) => panic!("seed {seed}: {e}"),
                },
            }
        }
    }
}

#[test]
fn an_unslotted_pool_is_used_in_whole_words() {
    for purpose in UNSLOTTED {
        let d = tempfile::tempdir().unwrap();
        assert!(
            matches!(
                create(d.path(), purpose, 20),
                Err(EntropyError::InvalidLength)
            ),
            "{purpose:?}"
        );
        let p = create(d.path(), purpose, 64).unwrap();
        for len in [9, 12, 15, 17] {
            assert!(
                matches!(p.reserve(len), Err(EntropyError::InvalidLength)),
                "{purpose:?} {len}"
            );
            assert!(matches!(
                p.peek_unspent(0, len),
                Err(EntropyError::InvalidLength)
            ));
        }
        assert!(matches!(
            p.peek_unspent(4, 8),
            Err(EntropyError::OffBoundary(4))
        ));
        assert!(matches!(
            p.replenish(64, &material(12)),
            Err(EntropyError::InvalidLength)
        ));
        assert!(matches!(
            p.replenish(68, &material(8)),
            Err(EntropyError::InvalidLength)
        ));
        assert_eq!(
            p.stats().unwrap(),
            Stats {
                capacity: 64,
                consumed: 0,
                remaining: 64
            },
            "{purpose:?}: nothing spent"
        );
        assert_eq!(p.reserve(24).unwrap().offset(), 0);
        assert_eq!(p.reserve(8).unwrap().offset(), 24);
        assert_eq!(
            p.replenish(64, &material(16)).unwrap(),
            Replenished::Appended
        );
    }
}

#[test]
fn a_record_off_a_word_boundary_is_corrupt() {
    let cases = [
        (12, 64, "cursor off a word boundary"),
        (0, 60, "committed length off a word boundary"),
    ];
    for (cursor, committed, why) in cases {
        let d = tempfile::tempdir().unwrap();
        drop(create(d.path(), Purpose::Encryption, 64).unwrap());
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(paths(d.path(), ID).1)
            .unwrap();
        let rec = Record {
            seq: 5,
            cursor,
            committed,
        };
        write_record(&mut f, ID, rec).unwrap();
        match Pool::open(d.path(), ID, Witnessing::Unwitnessed) {
            Err(EntropyError::Corrupt(m)) => assert_eq!(m, why),
            other => panic!("{why}: {other:?}"),
        }
    }
}

#[test]
fn a_witness_floor_stays_on_a_word_whatever_the_lease() {
    for lease in [1u64, 3, 7, 12, 100, 4096] {
        let (d, w) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let witness = FileWitness::open_on_pool_file_system(w.path()).unwrap();
        let on = Witnessing::Witnessed {
            witness: &witness,
            lease,
        };
        let p = Pool::create(
            d.path(),
            ID,
            Purpose::Encryption,
            Provenance::ProvisionedShared,
            &material(320),
            on,
        )
        .unwrap();
        for len in [8, 16, 24] {
            p.reserve(len).unwrap();
            let floor = p.witness_floor().unwrap();
            assert!(floor.is_multiple_of(8), "lease {lease}: floor {floor}");
        }
        let floor = p.witness_floor().unwrap();
        drop(p);
        let p = Pool::open(d.path(), ID, on).unwrap();
        assert_eq!(consumed(&p), floor, "lease {lease}");
        if floor < 320 {
            assert_eq!(p.reserve(8).unwrap().offset(), floor, "lease {lease}");
        }
    }
}

#[test]
fn a_region_with_any_erased_word_is_refused_and_stays_spent() {
    let d = tempfile::tempdir().unwrap();
    drop(create(d.path(), Purpose::Encryption, 64).unwrap());
    // One word in the middle of unspent material reads as erased.
    let (pf, _) = paths(d.path(), ID);
    let mut raw = read(&pf);
    let at = HEADER_LEN as usize + 24;
    raw[at..at + 8].fill(0);
    put(&pf, &raw);
    let p = open(d.path());
    assert!(matches!(p.peek_unspent(16, 24), Err(EntropyError::Burned)));
    assert_eq!(consumed(&p), 0, "a read spends nothing");
    assert!(matches!(p.reserve(40), Err(EntropyError::Burned)));
    assert_eq!(consumed(&p), 40, "the region stays spent");
    let r = p.reserve(8).unwrap();
    assert_eq!((r.offset(), r.as_bytes()), (40, &material(64)[40..48]));
}

/// An erasure cut short where storage cuts writes: at a 512-byte sector or a 4 KiB page of the
/// file. Either part may be the one that reached the disk. Then the cursor file is put back to
/// before the reservation (or the storage lost its write). Every word, and every slot, must be
/// either erased or untouched, so nothing is issued with zero bytes in it.
#[test]
fn an_erasure_cut_at_a_sector_leaves_whole_words_and_slots() {
    for purpose in [Purpose::Encryption, Purpose::SlottedAuthentication] {
        for boundary in [512u64, 1024, 4096] {
            for kept_first in [true, false] {
                let ctx = format!("{purpose:?} cut at {boundary}, first part kept: {kept_first}");
                let d = tempfile::tempdir().unwrap();
                let n = 8192;
                let p = create(d.path(), purpose, n).unwrap();
                let (pf, cf) = paths(d.path(), ID);
                let before = read(&cf);
                let original = read(&pf);
                // Spent (and erased) past the cut.
                let spent = (boundary + 64).next_multiple_of(SLOT);
                if purpose == Purpose::SlottedAuthentication {
                    p.burn_slots_to(spent).unwrap();
                } else {
                    p.reserve(spent as usize).unwrap();
                }
                drop(p);
                // Undo the part of the erasure that did not reach the disk.
                let mut raw = read(&pf);
                let cut = boundary as usize;
                if kept_first {
                    raw[cut..].copy_from_slice(&original[cut..]);
                } else {
                    raw[..cut].copy_from_slice(&original[..cut]);
                }
                put(&pf, &raw);
                put(&cf, &before);
                let p = open(d.path());
                while consumed(&p) < spent + 64 {
                    let got = if purpose == Purpose::SlottedAuthentication {
                        p.reserve_slot().map(|s| s.as_bytes().to_vec())
                    } else {
                        p.reserve(8).map(|r| r.as_bytes().to_vec())
                    };
                    match got {
                        Ok(b) => assert!(!b.contains(&0), "{ctx}: zero bytes issued"),
                        Err(EntropyError::Burned) => {}
                        Err(e) => panic!("{ctx}: {e}"),
                    }
                }
            }
        }
    }
}

#[test]
fn material_starts_where_sectors_and_pages_start_a_slot() {
    assert!(HEADER_LEN.is_multiple_of(SLOT) && 512 % SLOT == 0);
}

#[test]
fn a_witness_floor_off_a_word_is_refused_before_anything_is_written() {
    let (d, w) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let witness = FileWitness::open_on_pool_file_system(w.path()).unwrap();
    let on = Witnessing::Witnessed {
        witness: &witness,
        lease: 8,
    };
    drop(
        Pool::create(
            d.path(),
            ID,
            Purpose::Encryption,
            Provenance::ProvisionedShared,
            &material(64),
            on,
        )
        .unwrap(),
    );
    witness
        .claim(ID)
        .unwrap()
        .raise(Mark { base: 0, floor: 13 })
        .unwrap();
    let (pf, cf) = paths(d.path(), ID);
    let files = (read(&pf), read(&cf));
    assert!(matches!(
        Pool::open(d.path(), ID, on),
        Err(EntropyError::Corrupt(_))
    ));
    assert_eq!((read(&pf), read(&cf)), files, "nothing written");
}
