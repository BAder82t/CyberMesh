#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const ID: PoolId = PoolId([7; 16]);

fn material(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8 + 1).collect()
}

struct Rig {
    pool: tempfile::TempDir,
    witness: tempfile::TempDir,
}

impl Rig {
    fn new(n: usize, lease: u64) -> Self {
        let r = Self {
            pool: tempfile::tempdir().unwrap(),
            witness: tempfile::tempdir().unwrap(),
        };
        let w = r.witness();
        Pool::create(
            r.pool.path(),
            ID,
            Purpose::Encryption,
            Provenance::ProvisionedShared,
            &material(n),
            Witnessing::Witnessed { witness: &w, lease },
        )
        .unwrap();
        r
    }
    fn witness(&self) -> FileWitness {
        FileWitness::open_on_pool_file_system(self.witness.path()).unwrap()
    }
    fn try_open(&self, lease: u64) -> Result<Pool, EntropyError> {
        let w = self.witness();
        Pool::open(
            self.pool.path(),
            ID,
            Witnessing::Witnessed { witness: &w, lease },
        )
    }
    fn open(&self, lease: u64) -> Pool {
        self.try_open(lease).unwrap()
    }
    fn mark(&self) -> Mark {
        self.witness().claim(ID).unwrap().mark()
    }
}

/// The two pool files, as a backup would hold them.
fn backup(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    let (p, c) = paths(dir, ID);
    (std::fs::read(p).unwrap(), std::fs::read(c).unwrap())
}

/// Overwrite the pool files in place (same inodes), as a block-level restore would.
fn restore(dir: &Path, b: &(Vec<u8>, Vec<u8>)) {
    let (p, c) = paths(dir, ID);
    std::fs::write(p, &b.0).unwrap();
    std::fs::write(c, &b.1).unwrap();
}

#[test]
fn a_restored_pool_never_offers_spent_bytes_and_says_so() {
    let r = Rig::new(4096, 64);
    let b = backup(r.pool.path());
    let spent_to = {
        let p = r.open(64);
        p.reserve(104).unwrap();
        let last = p.reserve(104).unwrap();
        last.offset() + 104
    };
    restore(r.pool.path(), &b);
    let p = r.open(64);
    assert_eq!(p.restores_detected(), 1);
    let next = p.reserve(16).unwrap();
    assert!(next.offset() >= spent_to, "{} < {spent_to}", next.offset());
    // The resurrected bytes below the floor are erased again.
    let raw = std::fs::read(paths(r.pool.path(), ID).0).unwrap();
    let end = HEADER_LEN as usize + next.offset() as usize;
    assert!(raw[HEADER_LEN as usize..end].iter().all(|&x| x == 0));
}

#[test]
fn a_normal_restart_burns_less_than_a_lease_and_is_not_called_a_restore() {
    let r = Rig::new(4096, 256);
    r.open(256).reserve(40).unwrap();
    let p = r.open(256);
    assert_eq!(p.restores_detected(), 0);
    assert_eq!(p.stats().unwrap().consumed, 256);
}

#[test]
fn a_lease_of_one_loses_nothing_on_restart() {
    let r = Rig::new(4096, 1);
    r.open(1).reserve(40).unwrap();
    assert_eq!(r.open(1).stats().unwrap().consumed, 40);
}

#[test]
fn a_crash_after_the_witness_write_burns_and_is_not_called_a_restore() {
    let r = Rig::new(4096, 64);
    {
        let p = r.open(64);
        p.reserve(16).unwrap();
        p.crash_after_witness.store(true, Ordering::SeqCst);
        assert!(matches!(p.reserve(104), Err(EntropyError::Injected)));
    }
    assert!(r.mark().floor >= 120);
    let p = r.open(64);
    assert_eq!(p.restores_detected(), 0);
    assert!(p.stats().unwrap().consumed >= 120);
}

#[test]
fn a_rollback_under_a_live_handle_is_caught_at_the_next_use() {
    let r = Rig::new(4096, 1024);
    let p = r.open(1024);
    p.reserve(16).unwrap();
    let b = backup(r.pool.path());
    let later = p.reserve(16).unwrap();
    restore(r.pool.path(), &b);
    // Within one lease the witness floor alone would not show this; the handle's memory does.
    let next = p.reserve(16).unwrap();
    assert!(next.offset() >= later.offset() + 16);
    assert_eq!(p.restores_detected(), 1);
}

#[test]
fn peeking_after_a_live_rollback_refuses_spent_offsets() {
    let r = Rig::new(4096, 1);
    let p = r.open(1);
    let b = backup(r.pool.path());
    p.reserve(32).unwrap();
    restore(r.pool.path(), &b);
    assert!(matches!(
        p.peek_unspent(0, 32),
        Err(EntropyError::AlreadySpent { .. })
    ));
}

#[test]
fn a_missing_witness_record_stops_the_pool() {
    let r = Rig::new(4096, 64);
    let f = std::fs::read_dir(r.witness.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    std::fs::remove_file(f.path()).unwrap();
    assert!(matches!(
        r.try_open(64),
        Err(EntropyError::Witness(WitnessError::Missing))
    ));
}

#[test]
fn a_corrupt_witness_record_stops_the_pool() {
    let r = Rig::new(4096, 64);
    let f = std::fs::read_dir(r.witness.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    std::fs::write(f.path(), [0u8; 64]).unwrap();
    assert!(matches!(
        r.try_open(64),
        Err(EntropyError::Witness(WitnessError::Corrupt))
    ));
}

#[test]
fn a_witness_behind_the_pool_stops_the_pool() {
    let r = Rig::new(4096, 64);
    let f = std::fs::read_dir(r.witness.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let old = std::fs::read(&f).unwrap();
    r.open(64).reserve(16).unwrap();
    std::fs::write(&f, old).unwrap();
    assert!(matches!(r.try_open(64), Err(EntropyError::WitnessBehind)));
}

#[test]
fn witnessed_and_unwitnessed_pools_cannot_be_opened_as_each_other() {
    let r = Rig::new(4096, 64);
    assert!(matches!(
        Pool::open(r.pool.path(), ID, Witnessing::Unwitnessed),
        Err(EntropyError::WitnessRequired)
    ));
    let d = tempfile::tempdir().unwrap();
    Pool::create(
        d.path(),
        ID,
        Purpose::Encryption,
        Provenance::ProvisionedShared,
        &material(64),
        Witnessing::Unwitnessed,
    )
    .unwrap();
    let w = r.witness();
    assert!(matches!(
        Pool::open(
            d.path(),
            ID,
            Witnessing::Witnessed {
                witness: &w,
                lease: 1
            }
        ),
        Err(EntropyError::NotWitnessed)
    ));
}

#[test]
fn only_one_handle_may_hold_a_witnessed_pool() {
    let r = Rig::new(4096, 64);
    let first = r.open(64);
    assert!(matches!(
        r.try_open(64),
        Err(EntropyError::Witness(WitnessError::Busy))
    ));
    drop(first);
    r.open(64);
}

#[test]
fn the_recorded_accounting_can_be_read_while_a_handle_holds_the_pool() {
    let r = Rig::new(4096, 1);
    let held = r.open(1);
    held.reserve(64).unwrap();
    let seen = Pool::recorded_stats(r.pool.path(), ID).unwrap();
    assert_eq!(seen, held.stats().unwrap());
    assert_eq!((seen.consumed, seen.capacity), (64, 4096));
    // Nothing was locked or moved by reading.
    held.reserve(8).unwrap();
    assert_eq!(
        Pool::recorded_stats(r.pool.path(), ID).unwrap().consumed,
        72
    );
}

#[test]
fn a_witness_inside_the_pool_directory_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let inner = d.path().join("w");
    std::fs::create_dir(&inner).unwrap();
    for dir in [d.path(), inner.as_path()] {
        let w = FileWitness::open_on_pool_file_system(dir).unwrap();
        let made = Pool::create(
            d.path(),
            ID,
            Purpose::Encryption,
            Provenance::ProvisionedShared,
            &material(64),
            Witnessing::Witnessed {
                witness: &w,
                lease: 1,
            },
        );
        assert!(matches!(made, Err(EntropyError::WitnessInsidePool)));
    }
}

/// Two temporary directories share a file system: a snapshot of it would take pool and witness
/// together, so the pool refuses the witness, before it creates anything and before it reads
/// anything when opened.
#[test]
fn a_witness_on_the_pools_file_system_is_refused() {
    let (pool, witness) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let w = FileWitness::open(witness.path()).unwrap();
    let create = |w: &FileWitness| {
        Pool::create(
            pool.path(),
            ID,
            Purpose::Encryption,
            Provenance::ProvisionedShared,
            &material(64),
            Witnessing::Witnessed {
                witness: w,
                lease: 1,
            },
        )
    };
    let made = create(&w);
    assert!(
        matches!(made, Err(EntropyError::WitnessOnPoolFileSystem)),
        "{made:?}"
    );
    assert_eq!(std::fs::read_dir(pool.path()).unwrap().count(), 0);
    assert_eq!(std::fs::read_dir(witness.path()).unwrap().count(), 0);

    // Made with the test-only witness, then opened with a checked one.
    let test_only = FileWitness::open_on_pool_file_system(witness.path()).unwrap();
    create(&test_only).unwrap().reserve(8).unwrap();
    let opened = Pool::open(
        pool.path(),
        ID,
        Witnessing::Witnessed {
            witness: &w,
            lease: 1,
        },
    );
    assert!(
        matches!(opened, Err(EntropyError::WitnessOnPoolFileSystem)),
        "{opened:?}"
    );
    assert_eq!(Pool::recorded_stats(pool.path(), ID).unwrap().consumed, 8);
}

#[test]
fn whether_a_witness_shares_a_file_system_is_read_from_the_device_and_fails_closed() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let w = FileWitness::open(a.path()).unwrap();
    assert!(w.shares_file_system_with(b.path()));
    assert!(
        w.shares_file_system_with(&b.path().join("missing")),
        "a path that cannot be read is taken to share the file system"
    );
    assert!(
        !FileWitness::open_on_pool_file_system(a.path())
            .unwrap()
            .shares_file_system_with(b.path())
    );
    // `/dev` is a file system of its own on Linux and on macOS.
    #[cfg(unix)]
    assert!(
        !FileWitness::open(Path::new("/dev"))
            .unwrap()
            .shares_file_system_with(b.path())
    );
}

#[test]
fn a_zero_lease_is_refused() {
    let r = Rig::new(64, 1);
    assert!(matches!(r.try_open(0), Err(EntropyError::InvalidLease)));
}

#[test]
fn creating_over_an_existing_witness_record_leaves_no_pool_behind() {
    let r = Rig::new(64, 1);
    let d = tempfile::tempdir().unwrap();
    let w = r.witness();
    let made = Pool::create(
        d.path(),
        ID,
        Purpose::Encryption,
        Provenance::ProvisionedShared,
        &material(64),
        Witnessing::Witnessed {
            witness: &w,
            lease: 1,
        },
    );
    assert!(matches!(
        made,
        Err(EntropyError::Witness(WitnessError::Exists))
    ));
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn a_witness_record_is_never_lowered() {
    let r = Rig::new(4096, 64);
    r.open(64).reserve(104).unwrap();
    let mut c = r.witness().claim(ID).unwrap();
    let m = c.mark();
    for bad in [
        Mark {
            base: m.base,
            floor: m.floor - 1,
        },
        Mark {
            base: m.floor + 1,
            floor: m.floor,
        },
    ] {
        assert!(matches!(c.raise(bad), Err(WitnessError::Lowered)));
    }
    assert_eq!(c.mark(), m);
}

#[test]
fn restoring_a_copy_from_before_a_replenishment_burns_the_new_material_too() {
    let r = Rig::new(128, 1);
    let b = backup(r.pool.path());
    {
        let p = r.open(1);
        p.replenish(128, &material(128)).unwrap();
        p.reserve(200).unwrap();
    }
    restore(r.pool.path(), &b);
    let p = r.open(1);
    assert_eq!(p.restores_detected(), 1);
    assert_eq!(p.stats().unwrap().remaining, 0);
    p.replenish(128, &material(128)).unwrap();
    assert!(p.reserve(16).unwrap().offset() >= 200);
}

#[test]
fn the_floor_never_leaves_a_gap_too_small_to_burn() {
    let r = Rig::new(1 << 16, 32);
    let p = r.open(32);
    let mut end = 0;
    for len in (8..80).step_by(8).chain([24, 32, 8]) {
        end = p.reserve(len).unwrap().offset() + len as u64;
        let floor = p.witness_floor().unwrap();
        let gap = floor - end;
        assert!(gap == 0 || gap >= MIN_RESERVATION as u64, "gap {gap}");
    }
    assert!(end > 0);
}

/// Random reservations, restarts, backups and restores: no offset is ever issued twice.
#[test]
fn no_offset_is_issued_twice_across_random_restarts_and_restores() {
    for seed in 1..40u64 {
        let mut s = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut rnd = move |n: u64| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s % n
        };
        let lease = [1, 16, 100][seed as usize % 3];
        let r = Rig::new(1 << 14, lease);
        let mut saved = backup(r.pool.path());
        let mut pool = Some(r.open(lease));
        let mut issued = BTreeSet::new();
        for _ in 0..60 {
            match rnd(8) {
                0 => saved = backup(r.pool.path()),
                1 => {
                    pool = None;
                    restore(r.pool.path(), &saved);
                }
                2 => restore(r.pool.path(), &saved),
                3 => pool = None,
                _ => {
                    let p = pool.get_or_insert_with(|| r.open(lease));
                    let len = 8 * (1 + rnd(5) as usize);
                    match p.reserve(len) {
                        Ok(res) => {
                            for o in res.offset()..res.offset() + len as u64 {
                                assert!(issued.insert(o), "seed {seed}: offset {o} twice");
                            }
                        }
                        Err(EntropyError::Exhausted { .. }) => break,
                        Err(e) => panic!("seed {seed}: {e}"),
                    }
                }
            }
        }
    }
}

/// A witness that counts how often a record is written.
struct Counting {
    inner: FileWitness,
    writes: Arc<AtomicU64>,
}

struct CountingClaim {
    inner: Box<dyn WitnessClaim>,
    writes: Arc<AtomicU64>,
}

impl Witness for Counting {
    fn enroll(&self, pool: PoolId) -> Result<(), WitnessError> {
        self.inner.enroll(pool)
    }
    fn lies_within(&self, dir: &Path) -> bool {
        self.inner.lies_within(dir)
    }
    fn shares_file_system_with(&self, dir: &Path) -> bool {
        self.inner.shares_file_system_with(dir)
    }
    fn claim(&self, pool: PoolId) -> Result<Box<dyn WitnessClaim>, WitnessError> {
        Ok(Box::new(CountingClaim {
            inner: self.inner.claim(pool)?,
            writes: self.writes.clone(),
        }))
    }
}

impl WitnessClaim for CountingClaim {
    fn mark(&self) -> Mark {
        self.inner.mark()
    }
    fn raise(&mut self, to: Mark) -> Result<(), WitnessError> {
        if to != self.inner.mark() {
            self.writes.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.raise(to)
    }
}

#[test]
fn a_lease_saves_witness_writes() {
    let r = Rig::new(4096, 1024);
    let writes = Arc::new(AtomicU64::new(0));
    let w = Counting {
        inner: r.witness(),
        writes: writes.clone(),
    };
    let p = Pool::open(
        r.pool.path(),
        ID,
        Witnessing::Witnessed {
            witness: &w,
            lease: 1024,
        },
    )
    .unwrap();
    for _ in 0..50 {
        p.reserve(16).unwrap();
        p.stats().unwrap();
    }
    assert_eq!(writes.load(Ordering::SeqCst), 1);
}

#[test]
fn a_cursor_ahead_of_the_handle_but_within_the_floor_is_adopted_not_fatal() {
    // What a failed sync of an otherwise written cursor leaves behind.
    let r = Rig::new(4096, 1024);
    let p = r.open(1024);
    p.reserve(16).unwrap();
    let (_, c) = paths(r.pool.path(), ID);
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(c)
        .unwrap();
    let rec = read_record(&mut f, ID).unwrap();
    write_record(
        &mut f,
        ID,
        Record {
            seq: rec.seq + 1,
            cursor: 64,
            ..rec
        },
    )
    .unwrap();
    assert_eq!(p.reserve(16).unwrap().offset(), 64);
}

#[test]
fn the_rest_of_a_pool_can_be_discarded() {
    let r = Rig::new(64, 16);
    let p = r.open(16);
    p.reserve(56).unwrap();
    p.discard_rest().unwrap();
    assert_eq!(p.stats().unwrap().remaining, 0);
    assert_eq!(p.witness_floor(), Some(64));
}
