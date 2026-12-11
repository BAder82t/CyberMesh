//! Atomic replenishment (`docs/trust-fabric/design-replenish.md`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::collections::BTreeSet;

const ID: PoolId = PoolId([3; 16]);

/// The bytes at `[from, from + len)` of one long sequence in which every aligned 8-byte word is
/// distinct and no byte is zero. Batches are slices of it: a byte repeated anywhere in a pool shows
/// as a mismatch, and any zero a pool hands out was erased. Test fixture only; NOT secret
/// randomness.
fn seq(from: u64, len: usize) -> Vec<u8> {
    let (first, last) = (from / 8, (from + len as u64).div_ceil(8));
    let all: Vec<u8> = (first..last)
        .flat_map(|i| {
            // 0xa5, then i + 1 in base 255 with digits 1..=255.
            let mut w = [0xa5u8; 8];
            let mut n = i + 1;
            for b in w[1..].iter_mut().rev() {
                *b = (n % 255) as u8 + 1;
                n /= 255;
            }
            w
        })
        .collect();
    let skip = (from - first * 8) as usize;
    all[skip..skip + len].to_vec()
}

/// Bytes that are no part of the sequence and contain no run of 8 zero bytes.
fn other(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 7) as u8 + 0x40).collect()
}

/// Every kind of pool: plain and slotted, unwitnessed and witnessed (lease 32).
const KINDS: [(Purpose, Option<u64>); 4] = [
    (Purpose::Encryption, None),
    (Purpose::SlottedAuthentication, None),
    (Purpose::Encryption, Some(32)),
    (Purpose::SlottedAuthentication, Some(32)),
];

struct Rig {
    dir: tempfile::TempDir,
    wit: tempfile::TempDir,
    purpose: Purpose,
    lease: Option<u64>,
}

impl Rig {
    /// A pool holding the first `n` bytes of the sequence.
    fn new(purpose: Purpose, lease: Option<u64>, n: usize) -> (Self, Pool) {
        let r = Self {
            dir: tempfile::tempdir().unwrap(),
            wit: tempfile::tempdir().unwrap(),
            purpose,
            lease,
        };
        let w = FileWitness::open_on_pool_file_system(r.wit.path()).unwrap();
        let p = Pool::create(
            r.dir.path(),
            ID,
            purpose,
            Provenance::ProvisionedShared,
            &seq(0, n),
            r.witnessing(&w),
        )
        .unwrap();
        (r, p)
    }
    fn witnessing<'a>(&self, w: &'a FileWitness) -> Witnessing<'a> {
        match self.lease {
            None => Witnessing::Unwitnessed,
            Some(lease) => Witnessing::Witnessed { witness: w, lease },
        }
    }
    fn try_open(&self) -> Result<Pool, EntropyError> {
        let w = FileWitness::open_on_pool_file_system(self.wit.path()).unwrap();
        Pool::open(self.dir.path(), ID, self.witnessing(&w))
    }
    fn open(&self) -> Pool {
        self.try_open().unwrap()
    }
    fn ctx(&self) -> String {
        format!("{:?} lease {:?}", self.purpose, self.lease)
    }
    /// The whole pool file.
    fn raw(&self) -> Vec<u8> {
        std::fs::read(paths(self.dir.path(), ID).0).unwrap()
    }
    /// Write bytes past the end of the pool file, as an interrupted append leaves them.
    fn append_raw(&self, bytes: &[u8]) {
        let mut f = OpenOptions::new()
            .append(true)
            .open(paths(self.dir.path(), ID).0)
            .unwrap();
        f.write_all(bytes).unwrap();
    }
    fn record_file(&self) -> Vec<u8> {
        std::fs::read(paths(self.dir.path(), ID).1).unwrap()
    }
    /// Put an old copy of the cursor file back, in place.
    fn put_record_file(&self, b: &[u8]) {
        std::fs::write(paths(self.dir.path(), ID).1, b).unwrap();
    }
    fn write_record(&self, rec: Record) {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(paths(self.dir.path(), ID).1)
            .unwrap();
        write_record(&mut f, ID, rec).unwrap();
    }
}

fn capacity(p: &Pool) -> u64 {
    p.stats().unwrap().capacity
}

fn consumed(p: &Pool) -> u64 {
    p.stats().unwrap().consumed
}

/// Spend (or burn) up to `target`.
fn spend_to(p: &Pool, target: u64) {
    let cur = consumed(p);
    if cur >= target {
        return;
    }
    if p.purpose() == Purpose::SlottedAuthentication {
        p.burn_slots_to(target).unwrap();
    } else {
        p.reserve((target - cur) as usize).unwrap();
    }
}

/// Take everything left, in order: `(first offset, bytes)`.
fn drain(p: &Pool) -> (u64, Vec<u8>) {
    let st = p.stats().unwrap();
    let mut out = Vec::new();
    if p.purpose() == Purpose::SlottedAuthentication {
        loop {
            match p.reserve_slot() {
                Ok(s) => {
                    assert_eq!(s.offset(), st.consumed + out.len() as u64);
                    out.extend_from_slice(s.as_bytes());
                }
                Err(EntropyError::Exhausted { .. }) => break,
                Err(e) => panic!("{e}"),
            }
        }
    } else if st.remaining >= MIN_RESERVATION as u64 {
        let r = p.reserve(st.remaining as usize).unwrap();
        assert_eq!(r.offset(), st.consumed);
        out.extend_from_slice(r.as_bytes());
    }
    (st.consumed, out)
}

/// The pool holds exactly the first `total` bytes of the sequence, each once: no tail, nothing
/// repeated or shifted, and everything unspent comes out as the sequence's bytes at their offsets.
fn assert_exact(r: &Rig, p: &Pool, total: u64, ctx: &str) {
    assert_eq!(
        r.raw().len() as u64,
        HEADER_LEN + total,
        "{ctx}: file length"
    );
    assert_eq!(p.uncommitted_len().unwrap(), 0, "{ctx}: tail");
    assert_eq!(capacity(p), total, "{ctx}: capacity");
    let (from, bytes) = drain(p);
    assert_eq!(bytes, seq(from, (total - from) as usize), "{ctx}: content");
    assert_eq!(consumed(p), total, "{ctx}: drained");
}

/// Each crash point, and whether the batch is committed after it.
const STEPS: [(Crash, bool); 5] = [
    (Crash::InBatch, false),
    (Crash::AfterBatch, false),
    (Crash::InRecord, false),
    (Crash::ErrorAfterRecord, true),
    (Crash::AfterRecord, true),
];

#[test]
fn a_batch_is_appended_once_and_a_repeat_finds_it_present() {
    for (purpose, lease) in KINDS {
        let (r, p) = Rig::new(purpose, lease, 64);
        let ctx = r.ctx();
        assert_eq!(
            p.replenish(64, &seq(64, 96)).unwrap(),
            Replenished::Appended
        );
        assert_eq!(
            p.replenish(64, &seq(64, 96)).unwrap(),
            Replenished::AlreadyPresent
        );
        assert_exact(&r, &p, 160, &ctx);
    }
}

#[test]
fn a_crash_at_any_step_commits_all_or_nothing_and_the_retry_completes_it() {
    for (purpose, lease) in KINDS {
        for (step, committed) in STEPS {
            let (r, p) = Rig::new(purpose, lease, 64);
            let ctx = format!("{} {step:?}", r.ctx());
            spend_to(&p, 32);
            p.crash_next(step);
            assert!(
                matches!(p.replenish(64, &seq(64, 96)), Err(EntropyError::Injected)),
                "{ctx}"
            );
            drop(p);
            let p = r.open();
            let cap = capacity(&p);
            assert_eq!(cap, if committed { 160 } else { 64 }, "{ctx}");
            assert_eq!(p.restores_detected(), 0, "{ctx}: a crash is not a restore");
            if let Some(floor) = p.witness_floor() {
                assert!(floor <= cap, "{ctx}: floor {floor} beyond {cap}");
            }
            let expect = if committed {
                Replenished::AlreadyPresent
            } else {
                Replenished::Appended
            };
            assert_eq!(p.replenish(64, &seq(64, 96)).unwrap(), expect, "{ctx}");
            assert_eq!(
                p.replenish(64, &seq(64, 96)).unwrap(),
                Replenished::AlreadyPresent,
                "{ctx}"
            );
            assert_exact(&r, &p, 160, &ctx);
        }
    }
}

#[test]
fn an_error_reported_after_the_record_cuts_nothing_and_the_retry_finds_the_batch() {
    for (purpose, lease) in KINDS {
        let (r, p) = Rig::new(purpose, lease, 64);
        let ctx = r.ctx();
        p.crash_next(Crash::ErrorAfterRecord);
        assert!(matches!(
            p.replenish(64, &seq(64, 96)),
            Err(EntropyError::Injected)
        ));
        assert_eq!(r.raw().len() as u64, HEADER_LEN + 160, "{ctx}");
        assert_eq!(
            p.replenish(64, &seq(64, 96)).unwrap(),
            Replenished::AlreadyPresent,
            "{ctx}"
        );
        assert_exact(&r, &p, 160, &ctx);
    }
}

#[test]
fn an_error_while_writing_takes_back_only_what_the_call_wrote() {
    for (purpose, lease) in KINDS {
        let (r, p) = Rig::new(purpose, lease, 64);
        let ctx = r.ctx();
        p.crash_next(Crash::ErrorInBatch);
        assert!(matches!(
            p.replenish(64, &seq(64, 96)),
            Err(EntropyError::Injected)
        ));
        assert_eq!(p.uncommitted_len().unwrap(), 0, "{ctx}");
        assert_eq!(capacity(&p), 64, "{ctx}");
        // A tail an earlier crash left is not this call's to remove.
        r.append_raw(&seq(64, 40));
        p.crash_next(Crash::ErrorInBatch);
        assert!(matches!(
            p.replenish(64, &seq(64, 96)),
            Err(EntropyError::Injected)
        ));
        assert_eq!(p.uncommitted_len().unwrap(), 40, "{ctx}");
        assert_eq!(
            p.replenish(64, &seq(64, 96)).unwrap(),
            Replenished::Appended
        );
        assert_exact(&r, &p, 160, &ctx);
    }
}

#[test]
fn a_tail_is_used_only_when_it_is_the_start_of_the_batch() {
    let longer = seq(64, 104);
    let zeros = [0u8; 16];
    let cases: [(&str, Vec<u8>, bool); 6] = [
        ("none", Vec::new(), true),
        ("part of the batch", seq(64, 40), true),
        ("the whole batch", seq(64, 96), true),
        ("zeros", zeros.to_vec(), false),
        ("other bytes", other(24), false),
        ("longer than the batch", longer, false),
    ];
    for (purpose, lease) in KINDS {
        for (what, tail, usable) in &cases {
            let (r, p) = Rig::new(purpose, lease, 64);
            let ctx = format!("{} {what}", r.ctx());
            r.append_raw(tail);
            assert_eq!(p.uncommitted_len().unwrap(), tail.len() as u64, "{ctx}");
            assert_eq!(capacity(&p), 64, "{ctx}: a tail is not counted");
            if *usable {
                assert_eq!(
                    p.replenish(64, &seq(64, 96)).unwrap(),
                    Replenished::Appended,
                    "{ctx}"
                );
                assert_exact(&r, &p, 160, &ctx);
            } else {
                let before = r.raw();
                match p.replenish(64, &seq(64, 96)) {
                    Err(EntropyError::UncommittedTail { len }) => {
                        assert_eq!(len, tail.len() as u64, "{ctx}");
                    }
                    other => panic!("{ctx}: {other:?}"),
                }
                assert_eq!(r.raw(), before, "{ctx}: nothing written");
            }
        }
    }
}

#[test]
fn a_discard_drops_a_foreign_tail_and_an_unwitnessed_pool_keeps_one_that_may_be_erased() {
    for (purpose, lease) in KINDS {
        let (r, p) = Rig::new(purpose, lease, 64);
        let ctx = r.ctx();
        assert_eq!(p.discard_uncommitted().unwrap(), 0, "{ctx}");
        // Seven zero bytes are not a sign of erasure; eight are.
        let mut seven = other(16);
        seven[4..11].fill(0);
        r.append_raw(&seven);
        assert_eq!(p.discard_uncommitted().unwrap(), 16, "{ctx}");
        assert_eq!(r.raw().len() as u64, HEADER_LEN + 64, "{ctx}");
        let mut eight = other(16);
        eight[4..12].fill(0);
        r.append_raw(&eight);
        let before = r.raw();
        if lease.is_none() {
            assert!(
                matches!(p.discard_uncommitted(), Err(EntropyError::TailMayBeErased)),
                "{ctx}"
            );
            assert_eq!(r.raw(), before, "{ctx}: nothing changed");
        } else {
            assert_eq!(p.discard_uncommitted().unwrap(), 16, "{ctx}");
            assert_eq!(
                p.replenish(64, &seq(64, 96)).unwrap(),
                Replenished::Appended
            );
            assert_exact(&r, &p, 160, &ctx);
        }
    }
}

#[test]
fn a_discard_sees_erased_bytes_that_a_reservation_carried_across_the_older_end() {
    // A reservation from 8 bytes before the committed end that runs k bytes past it. In whole
    // words k is at least 8; the discard also counts zeros up to 7 bytes before the tail.
    for k in [8u64, 16, 24] {
        let (r, p) = Rig::new(Purpose::Encryption, None, 64);
        let ctx = format!("crossing by {k}");
        p.reserve(56).unwrap();
        let old = r.record_file();
        p.replenish(64, &seq(64, 96)).unwrap();
        let crossing = p.reserve(8 + k as usize).unwrap();
        assert_eq!(crossing.offset() + 8 + k, 64 + k, "{ctx}");
        drop(p);
        r.put_record_file(&old);
        let p = r.open();
        let before = r.raw();
        assert!(
            matches!(
                p.replenish(64, &seq(64, 96)),
                Err(EntropyError::UncommittedTail { len: 96 })
            ),
            "{ctx}"
        );
        assert!(
            matches!(p.discard_uncommitted(), Err(EntropyError::TailMayBeErased)),
            "{ctx}"
        );
        assert_eq!(r.raw(), before, "{ctx}: nothing changed");
    }
}

/// Whole words keep spent bytes in a tail at 8 or more, but the discard still counts zeros from 7
/// bytes before the tail, as a second line. Only a file changed by hand can show it.
#[test]
fn a_discard_counts_zeros_from_before_the_tail() {
    for k in 1..8usize {
        let (r, p) = Rig::new(Purpose::Encryption, None, 64);
        p.reserve(56).unwrap();
        drop(p);
        // The last committed word reads as erased, and the tail starts with k zero bytes.
        let (pf, _) = paths(r.dir.path(), ID);
        let mut raw = std::fs::read(&pf).unwrap();
        let end = raw.len();
        raw[end - 8..].fill(0);
        std::fs::write(&pf, &raw).unwrap();
        let mut tail = vec![0u8; k];
        tail.extend_from_slice(&other(16));
        r.append_raw(&tail);
        let p = r.open();
        assert!(
            matches!(p.discard_uncommitted(), Err(EntropyError::TailMayBeErased)),
            "{k} zero bytes"
        );
    }
}

#[test]
fn a_witnessed_pool_never_reissues_bytes_a_reservation_carried_across_the_older_end() {
    for k in [8u64, 16, 24] {
        let (r, p) = Rig::new(Purpose::Encryption, Some(1), 64);
        let ctx = format!("crossing by {k}");
        p.reserve(56).unwrap();
        let old = r.record_file();
        p.replenish(64, &seq(64, 96)).unwrap();
        let crossing = p.reserve(8 + k as usize).unwrap();
        drop(p);
        r.put_record_file(&old);
        let p = r.open();
        assert_eq!(p.discard_uncommitted().unwrap(), 96, "{ctx}");
        assert_eq!(
            p.replenish(64, &seq(64, 96)).unwrap(),
            Replenished::Appended
        );
        let (from, bytes) = drain(&p);
        assert_eq!(from, 64 + k, "{ctx}: burned past what was issued");
        assert_eq!(bytes, seq(from, bytes.len()), "{ctx}");
        for word in crossing.as_bytes().chunks(8) {
            assert!(!bytes.windows(8).any(|w| w == word), "{ctx}");
        }
    }
}

#[test]
fn a_discard_after_the_pool_was_spent_to_its_end_drops_a_foreign_tail() {
    for (purpose, lease) in KINDS {
        let (r, p) = Rig::new(purpose, lease, 64);
        let ctx = r.ctx();
        spend_to(&p, 64);
        r.append_raw(&other(32));
        assert_eq!(p.discard_uncommitted().unwrap(), 32, "{ctx}");
        assert_eq!(
            p.replenish(64, &seq(64, 96)).unwrap(),
            Replenished::Appended
        );
        assert_exact(&r, &p, 160, &ctx);
    }
}

#[test]
fn a_discard_cut_short_by_a_crash_can_be_finished() {
    for (purpose, lease) in KINDS {
        let (r, p) = Rig::new(purpose, lease, 64);
        let ctx = r.ctx();
        r.append_raw(&other(32));
        p.crash_next(Crash::AfterDiscardFill);
        assert!(
            matches!(p.discard_uncommitted(), Err(EntropyError::Injected)),
            "{ctx}"
        );
        drop(p);
        let p = r.open();
        assert_eq!(p.uncommitted_len().unwrap(), 32, "{ctx}");
        assert!(
            !r.raw()[HEADER_LEN as usize + 64..].contains(&0),
            "{ctx}: the overwritten tail does not look erased"
        );
        assert_eq!(p.discard_uncommitted().unwrap(), 32, "{ctx}");
        assert_eq!(
            p.replenish(64, &seq(64, 96)).unwrap(),
            Replenished::Appended
        );
        assert_exact(&r, &p, 160, &ctx);
    }
}

#[test]
fn a_record_rolled_back_under_an_open_witnessed_handle_is_burned_not_wedged() {
    for purpose in [Purpose::Encryption, Purpose::SlottedAuthentication] {
        let (r, p) = Rig::new(purpose, Some(32), 64);
        let ctx = r.ctx();
        spend_to(&p, 32);
        let old = r.record_file();
        p.replenish(64, &seq(64, 96)).unwrap();
        spend_to(&p, 96);
        let floor = p.witness_floor().unwrap();
        r.put_record_file(&old); // under the live handle
        let st = p.stats().unwrap();
        assert_eq!((st.consumed, st.capacity), (64, 64), "{ctx}");
        assert_eq!(p.restores_detected(), 1, "{ctx}");
        assert_eq!(p.discard_uncommitted().unwrap(), 96, "{ctx}");
        assert_eq!(
            p.replenish(64, &seq(64, 96)).unwrap(),
            Replenished::Appended
        );
        assert_eq!(consumed(&p), floor, "{ctx}: burned up to the floor");
        drop(p);
        let p = r.open();
        let (from, bytes) = drain(&p);
        assert!(from >= floor, "{ctx}");
        assert_eq!(bytes, seq(from, (160 - from) as usize), "{ctx}");
    }
}

#[test]
fn an_exhausted_record_sequence_fails_closed_without_a_panic() {
    let (r, p) = Rig::new(Purpose::Encryption, None, 64);
    p.replenish(64, &seq(64, 96)).unwrap();
    drop(p);
    r.write_record(Record {
        seq: u64::MAX,
        cursor: 0,
        committed: 160,
    });
    let p = r.open();
    for _ in 0..2 {
        assert!(matches!(p.reserve(8), Err(EntropyError::Corrupt(_))));
        assert!(matches!(
            p.replenish(64, &seq(64, 96)),
            Err(EntropyError::Corrupt(_))
        ));
        assert!(matches!(
            p.replenish(160, &seq(160, 32)),
            Err(EntropyError::Corrupt(_))
        ));
        assert!(matches!(p.discard_rest(), Err(EntropyError::Corrupt(_))));
    }
    assert_eq!(r.raw().len() as u64, HEADER_LEN + 160, "nothing appended");
}

#[test]
fn a_batch_that_does_not_fit_the_pool_is_refused_without_writing() {
    for (purpose, lease) in KINDS {
        let (r, p) = Rig::new(purpose, lease, 64);
        let ctx = r.ctx();
        p.replenish(64, &seq(64, 96)).unwrap();
        let before = r.raw();
        // A batch is missing before this one.
        assert!(
            matches!(
                p.replenish(192, &seq(192, 32)),
                Err(EntropyError::CapacityMismatch {
                    at: 192,
                    committed: 160
                })
            ),
            "{ctx}"
        );
        // Overlapping the end.
        assert!(
            matches!(
                p.replenish(128, &seq(128, 64)),
                Err(EntropyError::CapacityMismatch {
                    at: 128,
                    committed: 160
                })
            ),
            "{ctx}"
        );
        // Other bytes where the batch would lie.
        assert!(
            matches!(p.replenish(64, &other(96)), Err(EntropyError::NotThisBatch)),
            "{ctx}"
        );
        assert_eq!(r.raw(), before, "{ctx}: nothing written");
        // Malformed requests.
        assert!(matches!(
            p.replenish(160, &[]),
            Err(EntropyError::InvalidLength)
        ));
        assert!(matches!(
            p.replenish(u64::MAX - 8, &seq(0, 32)),
            Err(EntropyError::InvalidLength)
        ));
        if purpose == Purpose::SlottedAuthentication {
            assert!(matches!(
                p.replenish(160, &seq(160, 40)),
                Err(EntropyError::InvalidLength)
            ));
            assert!(matches!(
                p.replenish(176, &seq(176, 32)),
                Err(EntropyError::InvalidLength)
            ));
        }
        assert_exact(&r, &p, 160, &ctx);
    }
}

#[test]
fn a_batch_already_present_is_recognised_by_its_unspent_bytes() {
    for (purpose, lease) in KINDS {
        let (r, p) = Rig::new(purpose, lease, 64);
        let ctx = r.ctx();
        p.replenish(64, &seq(64, 96)).unwrap();
        spend_to(&p, 96);
        let spent = consumed(&p);
        assert!(spent < 160, "{ctx}");
        let present = |at, b: &[u8]| p.replenish(at, b);
        assert_eq!(
            present(64, &seq(64, 96)).unwrap(),
            Replenished::AlreadyPresent,
            "{ctx}"
        );
        // The unspent part differs.
        let mut wrong = seq(64, 96);
        *wrong.last_mut().unwrap() ^= 1;
        assert!(
            matches!(present(64, &wrong), Err(EntropyError::NotThisBatch)),
            "{ctx}"
        );
        // The initial material is all spent: the offset alone is the evidence.
        assert_eq!(
            present(0, &seq(0, 32)).unwrap(),
            Replenished::AlreadyPresent,
            "{ctx}"
        );
        assert_eq!(capacity(&p), 160, "{ctx}");
        assert_eq!(consumed(&p), spent, "{ctx}: nothing spent by the checks");
    }
}

#[test]
fn replaying_a_whole_provisioning_log_appends_each_batch_exactly_once() {
    let log: [(u64, usize); 3] = [(64, 96), (160, 32), (192, 128)];
    for (purpose, lease) in KINDS {
        let (r, p) = Rig::new(purpose, lease, 64);
        let ctx = r.ctx();
        for &(at, len) in &log[..2] {
            p.replenish(at, &seq(at, len)).unwrap();
        }
        p.crash_next(Crash::InBatch);
        let (at, len) = log[2];
        assert!(matches!(
            p.replenish(at, &seq(at, len)),
            Err(EntropyError::Injected)
        ));
        drop(p);
        let p = r.open();
        spend_to(&p, 96);
        let replay = |p: &Pool| -> Vec<Replenished> {
            log.iter()
                .map(|&(at, len)| p.replenish(at, &seq(at, len)).unwrap())
                .collect()
        };
        use Replenished::{AlreadyPresent as P, Appended as A};
        assert_eq!(replay(&p), [P, P, A], "{ctx}");
        assert_eq!(replay(&p), [P, P, P], "{ctx}");
        assert_exact(&r, &p, 320, &ctx);
    }
}

#[test]
fn racing_callers_append_a_batch_once_and_every_handle_sees_it() {
    for purpose in [Purpose::Encryption, Purpose::SlottedAuthentication] {
        let (r, p) = Rig::new(purpose, None, 64);
        let ctx = r.ctx();
        let early = r.open();
        let batch = seq(64, 96);
        // Separate handles (as separate processes would have) and threads sharing one handle.
        let results: Vec<Replenished> = std::thread::scope(|s| {
            let mut hs = Vec::new();
            for i in 0..8 {
                let (r, p, batch) = (&r, &p, &batch);
                hs.push(s.spawn(move || {
                    if i % 2 == 0 {
                        r.open().replenish(64, batch).unwrap()
                    } else {
                        p.replenish(64, batch).unwrap()
                    }
                }));
            }
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let appended = results
            .iter()
            .filter(|&&x| x == Replenished::Appended)
            .count();
        assert_eq!(appended, 1, "{ctx}: {results:?}");
        // A handle opened before the replenishment sees the batch at its next call.
        assert_exact(&r, &early, 160, &ctx);
    }
}

#[test]
fn a_torn_record_write_after_a_replenishment_keeps_the_batch() {
    let (r, p) = Rig::new(Purpose::Encryption, None, 64);
    p.replenish(64, &seq(64, 96)).unwrap(); // seq 1, slot 1
    p.reserve(16).unwrap(); // seq 2, slot 0
    drop(p);
    let mut raw = r.record_file();
    raw[3] ^= 0xff;
    r.put_record_file(&raw);
    let p = r.open();
    assert_eq!(capacity(&p), 160, "the older slot holds the batch too");
    assert_eq!(consumed(&p), 0);
    // The spent region is erased, so falling back cannot reissue it.
    assert!(matches!(p.reserve(16), Err(EntropyError::Burned)));
}

#[test]
fn a_rolled_back_record_never_lets_erased_material_back_into_an_unwitnessed_pool() {
    for purpose in [Purpose::Encryption, Purpose::SlottedAuthentication] {
        let (r, p) = Rig::new(purpose, None, 64);
        let ctx = r.ctx();
        spend_to(&p, 32);
        let old = r.record_file();
        p.replenish(64, &seq(64, 96)).unwrap();
        spend_to(&p, 96); // into the batch
        drop(p);
        r.put_record_file(&old);
        let p = r.open();
        assert_eq!((consumed(&p), capacity(&p)), (32, 64), "{ctx}");
        assert_eq!(p.uncommitted_len().unwrap(), 96, "{ctx}");
        let before = r.raw();
        assert!(
            matches!(
                p.replenish(64, &seq(64, 96)),
                Err(EntropyError::UncommittedTail { len: 96 })
            ),
            "{ctx}"
        );
        assert!(
            matches!(p.discard_uncommitted(), Err(EntropyError::TailMayBeErased)),
            "{ctx}"
        );
        assert_eq!(r.raw(), before, "{ctx}: erased material stays erased");
        // What the old cursor points at was erased: fail closed, as for any old cursor.
        let again = if purpose == Purpose::SlottedAuthentication {
            p.reserve_slot().map(|_| ())
        } else {
            p.reserve(16).map(|_| ())
        };
        assert!(matches!(again, Err(EntropyError::Burned)), "{ctx}");
    }
}

#[test]
fn a_rolled_back_record_over_unspent_material_can_be_discarded_and_appended_again() {
    for purpose in [Purpose::Encryption, Purpose::SlottedAuthentication] {
        let (r, p) = Rig::new(purpose, None, 64);
        let ctx = r.ctx();
        let old = r.record_file();
        p.replenish(64, &seq(64, 96)).unwrap();
        drop(p);
        r.put_record_file(&old);
        let p = r.open();
        assert_eq!(p.discard_uncommitted().unwrap(), 96, "{ctx}");
        assert_eq!(
            p.replenish(64, &seq(64, 96)).unwrap(),
            Replenished::Appended
        );
        assert_exact(&r, &p, 160, &ctx);
    }
}

#[test]
fn a_witnessed_pool_burns_a_batch_appended_again_after_a_record_rollback() {
    for purpose in [Purpose::Encryption, Purpose::SlottedAuthentication] {
        let (r, p) = Rig::new(purpose, Some(32), 64);
        let ctx = r.ctx();
        spend_to(&p, 32);
        let old = r.record_file();
        p.replenish(64, &seq(64, 96)).unwrap();
        spend_to(&p, 96);
        let floor = p.witness_floor().unwrap();
        assert!((96..160).contains(&floor), "{ctx}: {floor}");
        drop(p);
        r.put_record_file(&old);
        let p = r.open();
        assert_eq!(p.restores_detected(), 1, "{ctx}");
        assert!(matches!(
            p.replenish(64, &seq(64, 96)),
            Err(EntropyError::UncommittedTail { len: 96 })
        ));
        assert_eq!(p.discard_uncommitted().unwrap(), 96, "{ctx}");
        assert_eq!(
            p.replenish(64, &seq(64, 96)).unwrap(),
            Replenished::Appended
        );
        assert_eq!(consumed(&p), floor, "{ctx}: burned up to the floor at once");
        let (from, bytes) = drain(&p);
        assert_eq!(from, floor, "{ctx}");
        assert_eq!(bytes, seq(floor, (160 - floor) as usize), "{ctx}");
    }
}

#[test]
fn a_crash_between_the_commit_and_the_burn_is_finished_at_the_next_open() {
    let (r, p) = Rig::new(Purpose::Encryption, Some(1), 128);
    let (pp, cp) = paths(r.dir.path(), ID);
    let copy = (std::fs::read(&pp).unwrap(), std::fs::read(&cp).unwrap());
    p.replenish(128, &seq(128, 128)).unwrap();
    p.reserve(200).unwrap();
    drop(p);
    std::fs::write(&pp, &copy.0).unwrap();
    std::fs::write(&cp, &copy.1).unwrap();
    let p = r.open();
    assert_eq!(p.restores_detected(), 1);
    assert_eq!(p.stats().unwrap().remaining, 0);
    p.crash_next(Crash::AfterRecord);
    assert!(matches!(
        p.replenish(128, &seq(128, 128)),
        Err(EntropyError::Injected)
    ));
    drop(p);
    let p = r.open();
    assert_eq!(consumed(&p), 200);
    assert_eq!(p.reserve(16).unwrap().offset(), 200);
}

#[test]
fn pools_of_the_earlier_format_are_refused() {
    for magic in [b"CMEPOOL1", b"CMEPOOLW", b"CMEPOOL2", b"CMEPOLW2"] {
        let (d, w) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let witness = FileWitness::open_on_pool_file_system(w.path()).unwrap();
        let (pp, cp) = paths(d.path(), ID);
        let mut pool = open_rw(&pp, true).unwrap();
        pool.write_all(magic).unwrap();
        pool.write_all(&[1, 1]).unwrap();
        pool.write_all(&ID.0).unwrap();
        pool.write_all(&seq(0, 64)).unwrap();
        open_rw(&cp, true).unwrap().write_all(&[0u8; 48]).unwrap();
        for witnessing in [
            Witnessing::Unwitnessed,
            Witnessing::Witnessed {
                witness: &witness,
                lease: 1,
            },
        ] {
            assert!(
                matches!(
                    Pool::open(d.path(), ID, witnessing),
                    Err(EntropyError::OldFormat)
                ),
                "{magic:?} {witnessing:?}"
            );
        }
    }
}

#[test]
fn a_record_that_does_not_fit_its_pool_file_is_refused() {
    // The pool file is shorter than the material its record commits.
    let (r, p) = Rig::new(Purpose::Encryption, None, 64);
    drop(p);
    let f = OpenOptions::new()
        .write(true)
        .open(paths(r.dir.path(), ID).0)
        .unwrap();
    f.set_len(HEADER_LEN + 60).unwrap();
    assert!(matches!(r.try_open(), Err(EntropyError::Corrupt(_))));
    // A cursor beyond the committed material.
    let (r, p) = Rig::new(Purpose::Encryption, None, 64);
    drop(p);
    r.write_record(Record {
        seq: 5,
        cursor: 72,
        committed: 64,
    });
    assert!(matches!(r.try_open(), Err(EntropyError::Corrupt(_))));
    // A slotted pool's committed length off a slot boundary.
    let (r, p) = Rig::new(Purpose::SlottedAuthentication, None, 64);
    drop(p);
    r.write_record(Record {
        seq: 5,
        cursor: 0,
        committed: 48,
    });
    assert!(matches!(
        r.try_open(),
        Err(EntropyError::Corrupt(
            "committed length off a slot boundary"
        ))
    ));
}

/// Random batches, crashes at every step, retries, reservations and restarts: no offset is issued
/// twice, every issued byte is the sequence's byte at its offset, the pool counts only batches it
/// was given in full, and a witnessed pool never mistakes a crash for a restore.
#[test]
fn random_crashes_and_retries_never_issue_a_byte_twice() {
    const CRASHES: [Crash; 6] = [
        Crash::ErrorInBatch,
        Crash::InBatch,
        Crash::AfterBatch,
        Crash::InRecord,
        Crash::ErrorAfterRecord,
        Crash::AfterRecord,
    ];
    for seed in 1..41u64 {
        let mut s = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut rnd = move |n: u64| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s % n
        };
        let (purpose, lease) = KINDS[seed as usize % 4];
        let slotted = purpose == Purpose::SlottedAuthentication;
        let (r, p) = Rig::new(purpose, lease, 64);
        let ctx = format!("seed {seed} {}", r.ctx());
        let mut pool = Some(p);
        let mut acked = 64u64;
        let mut pending: Option<(u64, usize)> = None;
        let mut issued = BTreeSet::new();
        for _ in 0..60 {
            let p = pool.get_or_insert_with(|| r.open());
            match rnd(6) {
                0 => pool = None,
                1 | 2 => {
                    let (at, len) = pending.unwrap_or((acked, 32 * (1 + rnd(4) as usize)));
                    let crash = (rnd(3) == 0).then(|| CRASHES[rnd(6) as usize]);
                    if let Some(c) = crash {
                        p.crash_next(c);
                    }
                    match p.replenish(at, &seq(at, len)) {
                        Ok(_) => {
                            p.crash_clear(); // a stop the call did not reach
                            acked = at + len as u64;
                            pending = None;
                        }
                        Err(EntropyError::Injected) => {
                            pending = Some((at, len));
                            if !matches!(crash, Some(Crash::ErrorInBatch | Crash::ErrorAfterRecord))
                            {
                                pool = None; // the process died
                            }
                        }
                        Err(e) => panic!("{ctx}: {e}"),
                    }
                }
                _ => {
                    let got = if slotted {
                        p.reserve_slot()
                            .map(|s| (s.offset(), s.as_bytes().to_vec()))
                    } else {
                        p.reserve(8 * (1 + rnd(6) as usize))
                            .map(|x| (x.offset(), x.as_bytes().to_vec()))
                    };
                    match got {
                        Ok((at, bytes)) => {
                            assert_eq!(bytes, seq(at, bytes.len()), "{ctx}: at {at}");
                            for o in at..at + bytes.len() as u64 {
                                assert!(issued.insert(o), "{ctx}: offset {o} twice");
                            }
                        }
                        Err(EntropyError::Exhausted { .. }) => {}
                        Err(e) => panic!("{ctx}: {e}"),
                    }
                }
            }
            if let Some(p) = &pool {
                let cap = capacity(p);
                let whole = pending.map(|(at, len)| at + len as u64);
                assert!(cap == acked || Some(cap) == whole, "{ctx}: capacity {cap}");
                assert_eq!(p.restores_detected(), 0, "{ctx}");
            }
        }
        let p = pool.get_or_insert_with(|| r.open());
        if let Some((at, len)) = pending {
            p.replenish(at, &seq(at, len)).unwrap();
            acked = at + len as u64;
        }
        assert_eq!(r.raw().len() as u64, HEADER_LEN + acked, "{ctx}");
        assert_eq!(capacity(p), acked, "{ctx}");
        assert_eq!(p.restores_detected(), 0, "{ctx}");
    }
}
