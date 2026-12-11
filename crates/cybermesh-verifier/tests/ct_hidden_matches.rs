//! Hidden matches over seeded runs: step 3 of `docs/design-verified-brand-alerts.md`.
//!
//! Workers can leave a match out of their results. One operator that does so disagrees with
//! the other and is caught every time. Two colluding operators that leave out the same match
//! agree, and only a verifier's spot check of that tile catches them (section 5). These tests
//! measure the rate over fixed seeds, so the counts are the same on every run, and compare it
//! with the rate the spot-check rule gives:
//! - pick 0 is uniform over the task's 8 tiles: 1/8;
//! - pick 1 is uniform over the tiles some worker reported matches for, so it can only hit a
//!   tile that still reports another match;
//! - `confirm_brands` re-scans every tile with a reported match for a confirmed brand, so it
//!   catches a hidden match only if the tile still reports another match for that brand.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cybermesh_analysis::{Engine, EvidenceBundle, engine_spec};
use cybermesh_crypto::{Digest, canonical};
use cybermesh_ct::mock::{MockEntry, MockLog};
use cybermesh_ct::{TileSource, scan_tile, scan_tiles};
use cybermesh_protocol::ct::{CtScanResult, CtScanTask, TileScanResult};
use cybermesh_protocol::testkit::{TestNetwork, sign_bytes, test_key};
use cybermesh_protocol::*;
use cybermesh_verifier::ct::{CtOracle, CtPolicy, CtTaskVerifier};
use cybermesh_verifier::*;

const NOW: u64 = 1_800_000_000;
const TILES: u32 = 8;
const EXAMPLEBANK: &str = "examplebank-account-verify.example.net";
const PAYPAL: &str = "paypa1-billing-update.com";
const PAYPAL_2: &str = "paypa1-account-verify.com";

/// Entry 1320 (tile 5): the only match of its tile.
const ALONE: u64 = 1320;
/// Entry 1580 (tile 6): its tile also reports an `examplebank` match.
const BESIDE_OTHER_BRAND: u64 = 1580;
/// Entry 1841 (tile 7): its tile also reports another `paypal` match.
const BESIDE_SAME_BRAND: u64 = 1841;

/// 8 tiles; matches in tiles 0, 2, 5, 6 and 7 only.
fn log() -> MockLog {
    let entries: Vec<MockEntry> = (0..u64::from(TILES) * 256)
        .map(|i| MockEntry {
            names: vec![match i {
                10 | 600 | 1581 => EXAMPLEBANK.into(),
                ALONE | BESIDE_OTHER_BRAND | 1840 => PAYPAL.into(),
                BESIDE_SAME_BRAND => PAYPAL_2.into(),
                _ => format!("host{i}.example-org.com"),
            }],
            precert: i % 2 == 0,
        })
        .collect();
    MockLog::build("ct.example/hidden", &entries).unwrap()
}

/// The log as a verifier sees it, scanned once: every tile root proven against the signed
/// checkpoint, and the verifier's own scan of every tile.
struct Oracle {
    roots: BTreeMap<u64, Digest>,
    scans: BTreeMap<u64, TileScanResult>,
}

impl CtOracle for Oracle {
    fn tile_root(&self, _log: &str, tile: u64) -> Option<Digest> {
        self.roots.get(&tile).copied()
    }
    fn rescan(&self, _log: &str, tile: u64) -> Option<TileScanResult> {
        self.scans.get(&tile).cloned()
    }
}

struct Fx {
    net: TestNetwork,
    engine: Engine,
    oracle: Oracle,
    honest: Vec<TileScanResult>,
}

/// Operators a (the verifier's), b and c; the workers of b and c scan every task.
fn fx() -> Fx {
    let net = TestNetwork::new(&[("org-a", 1), ("org-b", 1), ("org-c", 1)], NOW);
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../datasets/demo/evidence");
    let engine = Engine::new(EvidenceBundle::load(&dir).unwrap());
    let log = log();
    let info = log.log_info("mock-log", "http://127.0.0.1/");
    let cp = cybermesh_ct::checkpoint::fetch_verified_checkpoint(&log, &info).unwrap();
    let mut roots = BTreeMap::new();
    let mut scans = BTreeMap::new();
    for t in 0..u64::from(TILES) {
        let root = cybermesh_ct::authenticated_tile_root(&log, &cp, t).unwrap();
        roots.insert(t, Digest(root));
        scans.insert(
            t,
            scan_tile(&log.data_tile(t).unwrap(), t, &engine).unwrap(),
        );
    }
    let (honest, _) = scan_tiles(&log, 0, TILES, &engine).unwrap();
    let reported: Vec<u64> = honest
        .iter()
        .filter(|t| !t.matches.is_empty())
        .map(|t| t.tile_index)
        .collect();
    assert_eq!(reported, vec![0, 2, 5, 6, 7], "the layout the rates assume");
    for i in [ALONE, BESIDE_OTHER_BRAND, BESIDE_SAME_BRAND] {
        assert!(
            honest[(i / 256) as usize]
                .matches
                .iter()
                .any(|m| m.index == i),
            "entry {i} is a match"
        );
    }
    Fx {
        net,
        engine,
        oracle: Oracle { roots, scans },
        honest,
    }
}

/// How a verifier settled a task in which workers hid entry `hidden`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settled {
    /// Every hiding worker faulted, nobody else; the record is not `Verified` (insufficient
    /// or disputed), so the coordinator scans the task again.
    Caught,
    /// Verified without the hidden match, nobody faulted.
    Survived,
}

impl Fx {
    fn task(&self, task_id: &str) -> (CtScanTask, Digest) {
        let task = CtScanTask {
            v: PROTOCOL_VERSION,
            network_id: self.net.network_id.clone(),
            task_id: task_id.into(),
            attempt: 0,
            issuer: self.net.issuer.key_id(),
            issued_at: NOW,
            expires_at: NOW + 600,
            nonce: "fedcba9876543210fedcba9876543210".into(),
            engine: engine_spec(),
            evidence: self.engine.evidence().pins.clone(),
            log_id: "mock-log".into(),
            first_tile: 0,
            tile_count: TILES,
            assignees: vec![self.net.worker_id(1), self.net.worker_id(2)],
            min_operators: 2,
        };
        let digest = Digest::of(&canonical::to_vec(&task).unwrap());
        (task, digest)
    }

    /// Signed results of workers 1 (org-b) and 2 (org-c); those in `hiding` leave out entry
    /// `hidden`.
    fn results(
        &self,
        task: &CtScanTask,
        digest: Digest,
        hidden: u64,
        hiding: &[usize],
    ) -> Vec<Vec<u8>> {
        [1usize, 2]
            .iter()
            .map(|&w| {
                let mut tiles = self.honest.clone();
                if hiding.contains(&w) {
                    tiles[(hidden / 256) as usize]
                        .matches
                        .retain(|m| m.index != hidden);
                }
                let r = CtScanResult {
                    v: PROTOCOL_VERSION,
                    network_id: self.net.network_id.clone(),
                    task_id: task.task_id.clone(),
                    attempt: 0,
                    task_digest: digest,
                    input_digest: task.input_digest().unwrap(),
                    worker: self.net.worker_id(w),
                    operator: self.net.workers[w].operator.clone(),
                    engine: engine_spec(),
                    evidence: task.evidence.clone(),
                    log_id: "mock-log".into(),
                    tiles,
                    completed_at: NOW + 1,
                    nonce: format!("{:032x}", w + 1),
                    usage: ResourceUsage::default(),
                    fetched_bytes: 0,
                };
                sign_bytes(payload_type::CT_RESULT, &r, &self.net.workers[w].key)
            })
            .collect()
    }

    /// One verifier settles one task with its secret `seed` (default policy: 2 spot checks).
    fn settle(
        &self,
        task: &(CtScanTask, Digest),
        results: &[Vec<u8>],
        hidden: u64,
        hiding: &[usize],
        confirm: &[&str],
        seed: &[u8],
    ) -> Settled {
        let mut v = CtTaskVerifier::new(
            task.0.clone(),
            task.1,
            VerifierId {
                key: test_key("verifier").key_id(),
                operator: OperatorId::new("org-a").unwrap(),
            },
            CtPolicy {
                confirm_brands: confirm.iter().map(|b| (*b).to_owned()).collect(),
                ..CtPolicy::default()
            },
            Policy::default(),
            Limits::default(),
        )
        .unwrap();
        for r in results {
            assert_eq!(
                v.submit(r, &self.net.manifest, NOW + 2),
                SubmitOutcome::Accepted
            );
        }
        let rec = v.finalize(Some(&self.engine), Some(&self.oracle), seed, NOW + 3);
        let faulted: BTreeSet<&str> = rec.faults.iter().map(|f| f.operator.as_str()).collect();
        let liars: BTreeSet<&str> = hiding
            .iter()
            .map(|w| self.net.workers[*w].operator.as_str())
            .collect();
        let ct = rec.ct.as_ref().unwrap();
        if rec.status == TaskStatus::Verified {
            // Only agreeing colluders can get a task verified, and then without the match.
            assert_eq!(hiding.len(), 2, "seed {seed:?}");
            assert!(faulted.is_empty(), "seed {seed:?}");
            assert!(!ct.matches.iter().any(|m| m.index == hidden));
            assert!(!ct.tiles_rescanned.contains(&(hidden / 256)));
            Settled::Survived
        } else {
            assert_eq!(faulted, liars, "seed {seed:?}: {:?}", rec.status);
            Settled::Caught
        }
    }
}

/// A verifier's secret seed: `verifier` tells independent verifiers apart.
fn seed(verifier: &str, i: u32) -> Vec<u8> {
    Digest::tagged(
        "test/ct-hidden-matches/seed",
        &[verifier.as_bytes(), &i.to_be_bytes()],
    )
    .0
    .to_vec()
}

/// Asserts that `count` of `n` lies within 4.5 standard deviations of the rate `p`, and returns
/// the measured rate.
fn near(what: &str, count: u32, n: u32, p: f64) -> f64 {
    let (c, n) = (f64::from(count), f64::from(n));
    let sd = (n * p * (1.0 - p)).sqrt();
    eprintln!(
        "{what}: {count} of {n} = {:.1} % (rule gives {:.1} %)",
        100.0 * c / n,
        100.0 * p
    );
    assert!(
        (c - n * p).abs() <= 4.5 * sd.max(1.0),
        "{what}: {count} of {n}, expected about {:.0}",
        n * p
    );
    c / n
}

#[test]
fn one_operator_hiding_a_match_is_caught_every_time() {
    let f = fx();
    let task = f.task("0123456789abcdef0123456789abcdef");
    for hidden in [ALONE, BESIDE_OTHER_BRAND, BESIDE_SAME_BRAND] {
        for confirm in [&[][..], &["paypal"]] {
            let results = f.results(&task.0, task.1, hidden, &[2]);
            for i in 0..64 {
                // The two results differ, so the verifier re-scans the whole task and faults
                // the hiding operator. One operator's result is left where 2 are needed, so
                // the task is not verified and is scanned again.
                assert_eq!(
                    f.settle(&task, &results, hidden, &[2], confirm, &seed("v", i)),
                    Settled::Caught,
                    "entry {hidden}, confirm {confirm:?}, seed {i}"
                );
            }
        }
    }
}

#[test]
fn colluders_hiding_a_tiles_only_match_are_caught_at_the_uniform_rate() {
    let f = fx();
    let task = f.task("0123456789abcdef0123456789abcdef");
    let results = f.results(&task.0, task.1, ALONE, &[1, 2]);
    let n = 1024u32;
    let (mut caught, mut survived_both) = (0u32, 0u32);
    for i in 0..n {
        let a = f.settle(&task, &results, ALONE, &[1, 2], &[], &seed("a", i));
        // Confirming the brand changes nothing: the tile reports no match left to confirm.
        if i < 128 {
            assert_eq!(
                f.settle(&task, &results, ALONE, &[1, 2], &["paypal"], &seed("a", i)),
                a,
                "seed {i}"
            );
        }
        let b = f.settle(&task, &results, ALONE, &[1, 2], &[], &seed("b", i));
        caught += u32::from(a == Settled::Caught);
        survived_both += u32::from(a == Settled::Survived && b == Settled::Survived);
    }
    // Section 5: at least 1/8 per verifier, so at most (7/8)^2 survive two verifiers.
    near("one verifier catches", caught, n, 1.0 / 8.0);
    near(
        "survives two verifiers",
        survived_both,
        n,
        (7.0f64 / 8.0).powi(2),
    );
}

#[test]
fn colluders_hiding_beside_another_reported_match_are_caught_more_often() {
    let f = fx();
    let task = f.task("0123456789abcdef0123456789abcdef");
    let n = 1024u32;
    // Pick 1 can now land on the tile: 1 - (7/8)(1 - 1/5) with 5 tiles reporting matches.
    // (Pick 1 drawn from all tiles would give 1 - (7/8)^2 here, too close to tell apart at
    // this n; the uniform-rate test above catches that with a wide margin.)
    let p = 1.0 - (7.0 / 8.0) * (4.0 / 5.0);
    for (what, hidden) in [
        ("beside another brand's match", BESIDE_OTHER_BRAND),
        ("beside the same brand's match", BESIDE_SAME_BRAND),
    ] {
        let results = f.results(&task.0, task.1, hidden, &[1, 2]);
        let caught = (0..n)
            .filter(|i| {
                f.settle(&task, &results, hidden, &[1, 2], &[], &seed("a", *i)) == Settled::Caught
            })
            .count();
        near(what, u32::try_from(caught).unwrap(), n, p);
    }
    // A verifier confirming the brand re-scans a tile that still reports a match for it, so
    // hiding one of a tile's two `paypal` matches is caught every time ...
    let results = f.results(&task.0, task.1, BESIDE_SAME_BRAND, &[1, 2]);
    for i in 0..128 {
        assert_eq!(
            f.settle(
                &task,
                &results,
                BESIDE_SAME_BRAND,
                &[1, 2],
                &["paypal"],
                &seed("a", i)
            ),
            Settled::Caught,
            "seed {i}"
        );
    }
    // ... but not when the match left beside it is another brand's: the outcome is the same
    // as without confirming.
    let results = f.results(&task.0, task.1, BESIDE_OTHER_BRAND, &[1, 2]);
    for i in 0..128 {
        assert_eq!(
            f.settle(
                &task,
                &results,
                BESIDE_OTHER_BRAND,
                &[1, 2],
                &["paypal"],
                &seed("a", i)
            ),
            f.settle(
                &task,
                &results,
                BESIDE_OTHER_BRAND,
                &[1, 2],
                &[],
                &seed("a", i)
            ),
            "seed {i}"
        );
    }
}

#[test]
fn hiding_one_match_in_each_of_ten_tasks_rarely_survives_two_verifiers() {
    let f = fx();
    let trials = 256u32;
    let mut survived = 0u32;
    for trial in 0..trials {
        let mut all = true;
        for k in 0..10u32 {
            // Every task has its own id, so the spot checks of its tiles are independent.
            let id = format!("{:032x}", u128::from(trial) << 8 | u128::from(k));
            let task = f.task(&id);
            let results = f.results(&task.0, task.1, ALONE, &[1, 2]);
            for v in ["a", "b"] {
                // One seed per verifier for the whole run, as a node keeps its seed.
                if f.settle(&task, &results, ALONE, &[1, 2], &[], &seed(v, trial))
                    == Settled::Caught
                {
                    all = false;
                }
            }
            if !all {
                break;
            }
        }
        survived += u32::from(all);
    }
    // Section 5: at most (7/8)^20, about 7 %. The band is wide at this n: the uniform-rate
    // test is what pins the per-verifier rate.
    near(
        "ten hidden matches survive two verifiers",
        survived,
        trials,
        (7.0f64 / 8.0).powi(20),
    );
}
