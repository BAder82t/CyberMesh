//! CT shard-scan verification against a mock log with real certificates.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use cybermesh_analysis::{Engine, EvidenceBundle, engine_spec};
use cybermesh_crypto::{Digest, canonical};
use cybermesh_ct::mock::{MockEntry, MockLog};
use cybermesh_ct::{TileSource, scan_tile, scan_tiles};
use cybermesh_protocol::ct::{CtMatch, CtScanResult, CtScanTask, TileScanResult};
use cybermesh_protocol::testkit::{TestNetwork, sign_bytes, test_key};
use cybermesh_protocol::*;
use cybermesh_verifier::ct::{CtOracle, CtPolicy, CtTaskVerifier};
use cybermesh_verifier::*;

/// The test network's own verifier (operator `org-a`).
fn vid() -> VerifierId {
    VerifierId {
        key: test_key("verifier").key_id(),
        operator: OperatorId::new("org-a").unwrap(),
    }
}

const NOW: u64 = 1_800_000_000;
const LOOKALIKE: &str = "examplebank-account-verify.example.net";
const FEED_LISTED: &str = "examplebank-secure-login.phish.localhost";

fn engine() -> Engine {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../datasets/demo/evidence");
    Engine::new(EvidenceBundle::load(&dir).unwrap())
}

/// 4 tiles; tile 1 holds a lookalike and a feed-listed phishing host, tile 3 another lookalike.
fn log() -> MockLog {
    let entries: Vec<MockEntry> = (0..1024)
        .map(|i| MockEntry {
            names: match i {
                300 => vec![LOOKALIKE.into()],
                301 => vec![FEED_LISTED.into()],
                900 => vec!["paypa1-billing-update.com".into()],
                _ => vec![format!("host{i}.example-org.com")],
            },
            precert: i % 2 == 0,
        })
        .collect();
    MockLog::build("ct.example/test", &entries).unwrap()
}

struct Oracle<'a> {
    log: &'a MockLog,
    engine: &'a Engine,
}

impl CtOracle for Oracle<'_> {
    fn tile_root(&self, _log: &str, tile: u64) -> Option<Digest> {
        // As in production: the checkpoint is verified against the pinned key, and the tile
        // root is proven against it.
        let info = self.log.log_info("mock-log", "http://127.0.0.1/");
        let cp = cybermesh_ct::checkpoint::fetch_verified_checkpoint(self.log, &info).ok()?;
        cybermesh_ct::authenticated_tile_root(self.log, &cp, tile)
            .ok()
            .map(Digest)
    }
    fn rescan(&self, _log: &str, tile: u64) -> Option<TileScanResult> {
        scan_tile(&self.log.data_tile(tile).ok()?, tile, self.engine).ok()
    }
}

struct Fx {
    net: TestNetwork,
    log: MockLog,
    engine: Engine,
    task: CtScanTask,
    digest: Digest,
    honest: Vec<TileScanResult>,
}

/// Operators a, b, c, m; workers 0..=3.
fn fx(assignees: &[usize]) -> Fx {
    let net = TestNetwork::new(
        &[("org-a", 1), ("org-b", 1), ("org-c", 1), ("org-m", 1)],
        NOW,
    );
    let engine = engine();
    let log = log();
    let task = CtScanTask {
        v: PROTOCOL_VERSION,
        network_id: net.network_id.clone(),
        task_id: "0123456789abcdef0123456789abcdef".into(),
        attempt: 0,
        issuer: net.issuer.key_id(),
        issued_at: NOW,
        expires_at: NOW + 600,
        nonce: "fedcba9876543210fedcba9876543210".into(),
        engine: engine_spec(),
        evidence: engine.evidence().pins.clone(),
        log_id: "mock-log".into(),
        first_tile: 0,
        tile_count: 4,
        assignees: assignees.iter().map(|i| net.worker_id(*i)).collect(),
        min_operators: 2,
    };
    let digest = Digest::of(&canonical::to_vec(&task).unwrap());
    let (honest, _) = scan_tiles(&log, 0, 4, &engine).unwrap();
    Fx {
        net,
        log,
        engine,
        task,
        digest,
        honest,
    }
}

impl Fx {
    fn result(&self, w: usize, tiles: Vec<TileScanResult>) -> Vec<u8> {
        let r = CtScanResult {
            v: PROTOCOL_VERSION,
            network_id: self.net.network_id.clone(),
            task_id: self.task.task_id.clone(),
            attempt: 0,
            task_digest: self.digest,
            input_digest: self.task.input_digest().unwrap(),
            worker: self.net.worker_id(w),
            operator: self.net.workers[w].operator.clone(),
            engine: engine_spec(),
            evidence: self.task.evidence.clone(),
            log_id: "mock-log".into(),
            tiles,
            completed_at: NOW + 1,
            nonce: format!("{:032x}", w + 1),
            usage: ResourceUsage::default(),
            fetched_bytes: 0,
        };
        sign_bytes(payload_type::CT_RESULT, &r, &self.net.workers[w].key)
    }

    fn verifier(&self, spot: usize) -> CtTaskVerifier {
        CtTaskVerifier::new(
            self.task.clone(),
            self.digest,
            vid(),
            CtPolicy {
                spot_check_tiles: spot,
                publish_warnings: true,
                publish_min_score_bp: 4000,
                ..CtPolicy::default()
            },
            Policy::default(),
            Limits::default(),
        )
        .unwrap()
    }

    fn oracle(&self) -> Oracle<'_> {
        Oracle {
            log: &self.log,
            engine: &self.engine,
        }
    }
}

fn names(rec: &VerificationRecord) -> Vec<String> {
    rec.outcomes.iter().map(|o| o.domain.clone()).collect()
}

#[test]
fn honest_shard_is_verified_and_findings_are_advisory_only() {
    let f = fx(&[0, 1]);
    let mut v = f.verifier(1);
    for w in [0, 1] {
        assert_eq!(
            v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2),
            SubmitOutcome::Accepted
        );
    }
    let rec = v.finalize(Some(&f.engine), Some(&f.oracle()), b"seed", NOW + 3);
    assert_eq!(rec.status, TaskStatus::Verified);
    assert!(rec.faults.is_empty());
    let ct = rec.ct.as_ref().unwrap();
    assert_eq!(ct.tiles_checked_against_log, 4);
    assert_eq!(ct.entries, 1024);
    // Typosquats/homographs are published (when enabled); a brand token merely appearing
    // in a name is not, even if feed-listed: CT evidence is advisory and conservative.
    assert!(
        names(&rec).contains(&"paypa1-billing-update.com".to_owned()),
        "{:?}",
        names(&rec)
    );
    assert!(!names(&rec).contains(&LOOKALIKE.to_owned()));
    assert!(
        rec.outcomes
            .iter()
            .all(|o| o.classification == Classification::Warn)
    );
    assert!(
        ct.matches.iter().any(|m| m.name == LOOKALIKE),
        "kept for investigation"
    );
}

#[test]
fn by_default_ct_findings_are_for_investigation_only() {
    let f = fx(&[0, 1]);
    let mut v = CtTaskVerifier::new(
        f.task.clone(),
        f.digest,
        vid(),
        CtPolicy::default(),
        Policy::default(),
        Limits::default(),
    )
    .unwrap();
    for w in [0, 1] {
        v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2);
    }
    let rec = v.finalize(Some(&f.engine), Some(&f.oracle()), b"seed", NOW + 3);
    assert_eq!(rec.status, TaskStatus::Verified);
    assert!(rec.outcomes.is_empty());
    assert!(!rec.ct.unwrap().matches.is_empty());
}

#[test]
fn omitted_matches_are_caught_by_spot_checks() {
    let f = fx(&[0, 1, 3]);
    let mut v = f.verifier(4); // spot-check every tile
    for w in [0, 1] {
        v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2);
    }
    let mut lying = f.honest.clone();
    lying[1].matches.clear(); // hide the lookalikes in tile 1
    v.submit(&f.result(3, lying), &f.net.manifest, NOW + 2);
    let rec = v.finalize(Some(&f.engine), Some(&f.oracle()), b"seed", NOW + 3);
    assert_eq!(rec.status, TaskStatus::Verified);
    assert_eq!(rec.faults.len(), 1);
    assert_eq!(rec.faults[0].operator.as_str(), "org-m");
    assert!(names(&rec).contains(&"paypa1-billing-update.com".to_owned()));
}

#[test]
fn colluders_cannot_publish_a_fabricated_lookalike() {
    // Two operators agree on a fabricated match in a tile that is not spot-checked.
    let f = fx(&[2, 3]);
    let mut v = f.verifier(0);
    let mut forged = f.honest.clone();
    forged[2].matches.push(CtMatch {
        index: 2 * 256 + 7,
        name: "paypa1-login-verify.example-shop.net".into(),
        risk_score_bp: 5600,
        verdict: Verdict::Suspicious,
        codes: vec![FindingCode::BrandLookalike],
    });
    for w in [2, 3] {
        v.submit(&f.result(w, forged.clone()), &f.net.manifest, NOW + 2);
    }
    let rec = v.finalize(Some(&f.engine), Some(&f.oracle()), b"seed", NOW + 3);
    assert!(!names(&rec).contains(&"paypa1-login-verify.example-shop.net".to_owned()));
    assert_eq!(
        rec.faults.len(),
        2,
        "both colluders proven wrong by the confirming rescan"
    );
    assert_eq!(rec.status, TaskStatus::Insufficient);
}

#[test]
fn wrong_tile_root_is_caught_against_the_log() {
    let f = fx(&[0, 1, 3]);
    let mut v = f.verifier(0);
    for w in [0, 1] {
        v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2);
    }
    let mut lazy = f.honest.clone();
    lazy[3].root = Digest::of(b"did not download tile 3");
    v.submit(&f.result(3, lazy), &f.net.manifest, NOW + 2);
    let rec = v.finalize(Some(&f.engine), Some(&f.oracle()), b"seed", NOW + 3);
    assert_eq!(rec.faults.len(), 1);
    assert_eq!(rec.faults[0].kind, FaultKind::IncorrectResult);
    assert_eq!(rec.status, TaskStatus::Verified);
}

#[test]
fn without_log_access_disagreement_is_disputed_and_nothing_is_published() {
    let f = fx(&[0, 3]);
    let mut v = f.verifier(1);
    v.submit(&f.result(0, f.honest.clone()), &f.net.manifest, NOW + 2);
    let mut other = f.honest.clone();
    other[0].matches.clear();
    other[1].matches.clear();
    v.submit(&f.result(3, other), &f.net.manifest, NOW + 2);
    let rec = v.finalize(Some(&f.engine), None, b"seed", NOW + 3);
    assert_eq!(rec.status, TaskStatus::Disputed);
    assert!(rec.outcomes.is_empty());
    // Agreement without log access: matches are listed for investigation but nothing is
    // published, because publishable tiles cannot be confirmed.
    let mut v = f.verifier(1);
    for w in [0, 1] {
        v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2);
    }
    let rec = v.finalize(Some(&f.engine), None, b"seed", NOW + 3);
    assert!(rec.outcomes.is_empty());
}

#[test]
fn binding_replay_and_equivocation() {
    let f = fx(&[0, 1]);
    let mut v = f.verifier(1);
    // Unassigned worker.
    assert!(matches!(
        v.submit(&f.result(2, f.honest.clone()), &f.net.manifest, NOW + 2),
        SubmitOutcome::Rejected(_)
    ));
    // Missing a tile.
    let mut short = f.honest.clone();
    short.pop();
    assert!(matches!(
        v.submit(&f.result(0, short), &f.net.manifest, NOW + 2),
        SubmitOutcome::Fault(FaultKind::DomainSetMismatch)
    ));
    // Equivocation.
    let ok = f.result(1, f.honest.clone());
    assert_eq!(
        v.submit(&ok, &f.net.manifest, NOW + 2),
        SubmitOutcome::Accepted
    );
    assert_eq!(
        v.submit(&ok, &f.net.manifest, NOW + 2),
        SubmitOutcome::Duplicate
    );
    let mut alt = f.honest.clone();
    alt[0].unparsed = 1;
    assert_eq!(
        v.submit(&f.result(1, alt), &f.net.manifest, NOW + 2),
        SubmitOutcome::Fault(FaultKind::Equivocation)
    );
    // A domain-task payload type is not a CT result.
    let bytes = sign_bytes(payload_type::RESULT, &f.task, &f.net.workers[1].key);
    assert!(matches!(
        v.submit(&bytes, &f.net.manifest, NOW + 2),
        SubmitOutcome::Rejected(_)
    ));
}

/// Oracle whose hash tile for `bad_tile` disagrees with its data tile (an inconsistent log or
/// CDN), optionally unable to serve data tiles at all.
struct SkewedOracle<'a> {
    inner: Oracle<'a>,
    bad_tile: u64,
    can_rescan: bool,
}

impl CtOracle for SkewedOracle<'_> {
    fn tile_root(&self, log: &str, tile: u64) -> Option<Digest> {
        if tile == self.bad_tile {
            return Some(Digest::of(b"hash tile disagrees with data tile"));
        }
        self.inner.tile_root(log, tile)
    }
    fn rescan(&self, log: &str, tile: u64) -> Option<TileScanResult> {
        if self.can_rescan {
            self.inner.rescan(log, tile)
        } else {
            None
        }
    }
}

#[test]
fn an_inconsistent_log_faults_nobody_and_is_disputed() {
    let f = fx(&[0, 1]);
    let mut v = f.verifier(0);
    for w in [0, 1] {
        v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2);
    }
    let oracle = SkewedOracle {
        inner: f.oracle(),
        bad_tile: 2,
        can_rescan: true,
    };
    let rec = v.finalize(Some(&f.engine), Some(&oracle), b"seed", NOW + 3);
    assert!(
        rec.faults.is_empty(),
        "honest workers are not blamed for the log"
    );
    assert_eq!(rec.status, TaskStatus::Disputed);
    assert!(rec.outcomes.is_empty());
    assert_eq!(rec.ct.unwrap().log_inconsistent_tiles, vec![2]);
}

#[test]
fn a_root_mismatch_the_verifier_cannot_settle_is_not_verified() {
    // Two colluders agree on a root that differs from the log; the verifier cannot fetch the
    // data tile, so it can prove nothing, but agreement alone must not verify the task.
    let f = fx(&[2, 3]);
    let mut v = f.verifier(0);
    let mut forged = f.honest.clone();
    forged[3].root = Digest::of(b"not the log's tile");
    for w in [2, 3] {
        v.submit(&f.result(w, forged.clone()), &f.net.manifest, NOW + 2);
    }
    let oracle = SkewedOracle {
        inner: f.oracle(),
        bad_tile: u64::MAX,
        can_rescan: false,
    };
    let rec = v.finalize(Some(&f.engine), Some(&oracle), b"seed", NOW + 3);
    assert!(rec.faults.is_empty());
    assert_ne!(rec.status, TaskStatus::Verified);
    assert!(rec.outcomes.is_empty());
}

#[test]
fn spot_checks_favour_tiles_with_reported_matches() {
    // Colluders fabricate a match in an otherwise empty tile, for the investigation report
    // (publishing off). With the default two spot checks, one drawn from tiles that report
    // matches, they are caught far more often than by a single uniform pick (1 in 4).
    let f = fx(&[2, 3]);
    let mut forged = f.honest.clone();
    forged[0].matches.push(CtMatch {
        index: 7,
        name: "paypa1-login-verify.example-shop.net".into(),
        risk_score_bp: 5600,
        verdict: Verdict::Suspicious,
        codes: vec![FindingCode::BrandLookalike],
    });
    let trials = 64u32;
    let mut caught = 0u32;
    for seed in 0..trials {
        let mut v = CtTaskVerifier::new(
            f.task.clone(),
            f.digest,
            vid(),
            CtPolicy::default(),
            Policy::default(),
            Limits::default(),
        )
        .unwrap();
        for w in [2, 3] {
            v.submit(&f.result(w, forged.clone()), &f.net.manifest, NOW + 2);
        }
        let rec = v.finalize(
            Some(&f.engine),
            Some(&f.oracle()),
            &seed.to_be_bytes(),
            NOW + 3,
        );
        if rec.faults.len() == 2 {
            caught += 1;
            assert_ne!(rec.status, TaskStatus::Verified);
        } else {
            assert!(rec.faults.is_empty());
        }
    }
    // Expected 1 - (3/4)(2/3) = 50 %.
    eprintln!("caught {caught} of {trials}");
    assert!(caught * 100 >= trials * 40, "caught {caught} of {trials}");
}

/// A log whose hash tiles for one tile contradict its signed checkpoint.
struct ContradictedOracle<'a> {
    inner: Oracle<'a>,
    bad_tile: u64,
}

impl CtOracle for ContradictedOracle<'_> {
    fn tile_root(&self, log: &str, tile: u64) -> Option<Digest> {
        (tile != self.bad_tile)
            .then(|| self.inner.tile_root(log, tile))
            .flatten()
    }
    fn rescan(&self, log: &str, tile: u64) -> Option<TileScanResult> {
        self.inner.rescan(log, tile)
    }
    fn proof_failed(&self, _log: &str, tile: u64) -> bool {
        tile == self.bad_tile
    }
}

#[test]
fn hash_tiles_contradicting_the_signed_checkpoint_dispute_the_task() {
    let f = fx(&[0, 1]);
    let mut v = f.verifier(0);
    for w in [0, 1] {
        v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2);
    }
    let oracle = ContradictedOracle {
        inner: f.oracle(),
        bad_tile: 1,
    };
    let rec = v.finalize(Some(&f.engine), Some(&oracle), b"seed", NOW + 3);
    assert!(rec.faults.is_empty(), "workers are not blamed for the log");
    assert_eq!(rec.status, TaskStatus::Disputed);
    assert!(rec.outcomes.is_empty());
    assert_eq!(rec.ct.unwrap().log_inconsistent_tiles, vec![1]);
}

/// Hash tiles for one tile withheld, and the verifier's copy of that data tile forged.
struct WithheldOracle<'a> {
    inner: Oracle<'a>,
    tile: u64,
}

impl CtOracle for WithheldOracle<'_> {
    fn tile_root(&self, log: &str, tile: u64) -> Option<Digest> {
        (tile != self.tile)
            .then(|| self.inner.tile_root(log, tile))
            .flatten()
    }
    fn rescan(&self, log: &str, tile: u64) -> Option<TileScanResult> {
        let mut r = self.inner.rescan(log, tile)?;
        if tile == self.tile {
            r.matches.clear();
            r.root = Digest::of(b"forged data tile");
        }
        Some(r)
    }
}

#[test]
fn unanchored_tiles_leave_the_task_insufficient_and_fault_nobody() {
    let f = fx(&[0, 1]);
    // Spot-check every tile, so the forged rescan of tile 1 is compared with the workers.
    let mut v = f.verifier(4);
    for w in [0, 1] {
        v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2);
    }
    let oracle = WithheldOracle {
        inner: f.oracle(),
        tile: 1,
    };
    let rec = v.finalize(Some(&f.engine), Some(&oracle), b"seed", NOW + 3);
    assert!(
        rec.faults.is_empty(),
        "an unanchored rescan is not evidence: {:?}",
        rec.faults
    );
    assert_eq!(rec.status, TaskStatus::Insufficient);
    assert!(rec.outcomes.is_empty());
}

// ---- Confirming chosen brands (`confirm_brands`, docs/design-verified-brand-alerts.md) ----

fn confirming(f: &Fx, spot: usize, brands: &[&str]) -> CtTaskVerifier {
    CtTaskVerifier::new(
        f.task.clone(),
        f.digest,
        vid(),
        CtPolicy {
            spot_check_tiles: spot,
            confirm_brands: brands.iter().map(|b| (*b).to_owned()).collect(),
            ..CtPolicy::default()
        },
        Policy::default(),
        Limits::default(),
    )
    .unwrap()
}

/// A match for `examplebank` in tile 0, where the log has none (a name the engine flags:
/// not under a popular domain such as `example.com`).
fn fabricated() -> CtMatch {
    CtMatch {
        index: 10,
        name: "examplebank-login-portal.net".into(),
        risk_score_bp: 6000,
        verdict: Verdict::Suspicious,
        codes: vec![FindingCode::BrandImpersonation],
    }
}

/// The record's matches that fall in `tile`.
fn matches_in(ct: &cybermesh_verifier::ct::CtScanDetail, tile: u64) -> Vec<CtMatch> {
    let range = tile * 256..(tile + 1) * 256;
    ct.matches
        .iter()
        .filter(|m| range.contains(&m.index))
        .cloned()
        .collect()
}

#[test]
fn tiles_with_a_match_for_a_confirmed_brand_are_rescanned_and_nothing_is_published() {
    let f = fx(&[0, 1]);
    // Tile 1 holds two `examplebank` names, tile 3 a `paypal` lookalike; spot checks are off,
    // so every re-scan below comes from the confirmation.
    for (brands, want) in [
        (&[][..], vec![]),
        (&["examplebank"][..], vec![1u64]),
        (&["paypal"][..], vec![3]),
        (&["examplebank", "paypal"][..], vec![1, 3]),
        (&["apple"][..], vec![]),
    ] {
        let mut v = confirming(&f, 0, brands);
        for w in [0, 1] {
            assert_eq!(
                v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2),
                SubmitOutcome::Accepted
            );
        }
        let rec = v.finalize(Some(&f.engine), Some(&f.oracle()), b"seed", NOW + 3);
        assert_eq!(rec.status, TaskStatus::Verified, "{brands:?}");
        assert!(rec.faults.is_empty(), "{brands:?}");
        let ct = rec.ct.as_ref().unwrap();
        assert_eq!(ct.tiles_rescanned, want, "{brands:?}");
        assert!(rec.recomputed == !want.is_empty(), "{brands:?}");
        // `publish_warnings` is off: confirming a brand never turns a match into a warning.
        assert!(rec.outcomes.is_empty(), "{brands:?}");
        for t in &want {
            assert_eq!(matches_in(ct, *t), f.honest[*t as usize].matches);
        }
    }
}

#[test]
fn a_fabricated_match_for_a_confirmed_brand_is_caught_by_the_confirmation() {
    let f = fx(&[0, 1]);
    let mut lie = f.honest.clone();
    lie[0].matches.push(fabricated());
    // Without the brand listed (and spot checks off) two colluding operators that sign the
    // same fabricated match are verified: nothing re-scans tile 0.
    let mut v = confirming(&f, 0, &[]);
    for w in [0, 1] {
        v.submit(&f.result(w, lie.clone()), &f.net.manifest, NOW + 2);
    }
    let rec = v.finalize(Some(&f.engine), Some(&f.oracle()), b"seed", NOW + 3);
    assert_eq!(rec.status, TaskStatus::Verified);
    assert!(rec.ct.unwrap().matches.contains(&fabricated()));

    // With the brand listed, the confirmation re-scans tile 0, finds no such match, re-scans
    // the whole task and faults both workers.
    let mut v = confirming(&f, 0, &["examplebank"]);
    for w in [0, 1] {
        v.submit(&f.result(w, lie.clone()), &f.net.manifest, NOW + 2);
    }
    let rec = v.finalize(Some(&f.engine), Some(&f.oracle()), b"seed", NOW + 3);
    assert_ne!(rec.status, TaskStatus::Verified);
    assert_eq!(rec.faults.len(), 2);
    assert!(
        rec.faults
            .iter()
            .all(|x| x.kind == FaultKind::IncorrectResult)
    );
    let ct = rec.ct.unwrap();
    assert_eq!(
        ct.tiles_rescanned,
        vec![0, 1, 2, 3],
        "a differing re-scan re-scans the task"
    );
    assert!(!ct.matches.contains(&fabricated()));
}

/// A tile that is only there for `confirm_brands` and cannot be re-scanned stays unconfirmed
/// (out of `tiles_rescanned`), and the task is settled exactly as without `confirm_brands`:
/// failing it would protect nothing, since nothing is published from a confirmation.
#[test]
fn a_confirmation_that_cannot_be_made_leaves_the_tile_unconfirmed_and_the_task_as_before() {
    let f = fx(&[0, 1]);
    /// The log's roots are available, its data tiles are not.
    struct RootsOnly<'a>(Oracle<'a>);
    impl CtOracle for RootsOnly<'_> {
        fn tile_root(&self, log: &str, tile: u64) -> Option<Digest> {
            self.0.tile_root(log, tile)
        }
        fn rescan(&self, _: &str, _: u64) -> Option<TileScanResult> {
            None
        }
    }
    let roots_only = RootsOnly(f.oracle());
    // No log access at all (the node's checkpoint is stale, or the log showed a split view),
    // then roots but no data tiles.
    for oracle in [None, Some(&roots_only as &dyn CtOracle)] {
        let mut status = Vec::new();
        for brands in [&[][..], &["examplebank"][..]] {
            let mut v = confirming(&f, 0, brands);
            for w in [0, 1] {
                v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2);
            }
            let rec = v.finalize(Some(&f.engine), oracle, b"seed", NOW + 3);
            assert!(rec.ct.as_ref().unwrap().tiles_rescanned.is_empty());
            assert!(rec.faults.is_empty());
            status.push(rec.status);
        }
        assert_eq!(status[0], TaskStatus::Verified, "control run");
        assert_eq!(status[1], status[0], "confirm_brands changes nothing here");
    }
}

/// Without an engine the verifier cannot attribute a match to a brand, so nothing is
/// confirmed; the alerting node requires a confirmation, so it raises no alert from this.
#[test]
fn without_an_engine_nothing_is_confirmed() {
    let f = fx(&[0, 1]);
    let mut v = confirming(&f, 0, &["examplebank"]);
    for w in [0, 1] {
        v.submit(&f.result(w, f.honest.clone()), &f.net.manifest, NOW + 2);
    }
    let rec = v.finalize(None, Some(&f.oracle()), b"seed", NOW + 3);
    assert!(rec.ct.unwrap().tiles_rescanned.is_empty());
}

/// The property the alerting node relies on (design section 2): in a `verified` record, the
/// matches of every tile in `tiles_rescanned` are the verifier's own scan of that tile, never
/// a worker's claim. Checked over lies by one, two or all three operators and many
/// spot-check seeds. When all of them sign the same lie, only the spot check and the
/// confirmation stand between it and a verified record.
#[test]
fn in_a_verified_record_every_rescanned_tile_holds_the_verifiers_own_scan() {
    let f = fx(&[0, 1, 2]);
    type Lie = fn(&mut Vec<TileScanResult>);
    // (what, lie, whether a record that verifies it with all three workers lying is a bug)
    let lies: [(&str, Lie, bool); 6] = [
        ("honest", |_| {}, false),
        (
            "fabricated confirmed-brand match",
            |t| t[0].matches.push(fabricated()),
            true,
        ),
        (
            "omitted one of a tile's confirmed-brand matches",
            |t| t[1].matches.retain(|m| m.name != LOOKALIKE),
            true,
        ),
        // The weak point of the design (section 5): a tile whose confirmed-brand matches are
        // all hidden has none left to confirm, so only a spot check of that tile catches it.
        (
            "omitted all of a tile's confirmed-brand matches",
            |t| t[1].matches.retain(|m| !m.name.starts_with("examplebank")),
            false,
        ),
        ("omitted other-brand match", |t| t[3].matches.clear(), false),
        (
            "skipped parsing",
            |t| t[2].names_digest = Digest::of(b"skipped"),
            false,
        ),
    ];
    let mut verified = 0;
    let mut verified_with_all_lying = 0;
    for (what, lie, bug_if_verified) in lies {
        for liars in [&[0usize][..], &[0, 1], &[0, 1, 2]] {
            for seed in 0..16u8 {
                let mut v = confirming(&f, 1, &["examplebank"]);
                for w in [0, 1, 2] {
                    let mut tiles = f.honest.clone();
                    if liars.contains(&w) {
                        lie(&mut tiles);
                    }
                    v.submit(&f.result(w, tiles), &f.net.manifest, NOW + 2);
                }
                let rec = v.finalize(Some(&f.engine), Some(&f.oracle()), &[seed], NOW + 3);
                if rec.status != TaskStatus::Verified {
                    continue;
                }
                verified += 1;
                if liars.len() == 3 && what != "honest" {
                    verified_with_all_lying += 1;
                    assert!(
                        !bug_if_verified,
                        "{what}, seed {seed}: verified although all workers lied"
                    );
                }
                let ct = rec.ct.unwrap();
                for t in 0..4u64 {
                    let confirmed_brand = matches_in(&ct, t).iter().any(|m| {
                        f.engine
                            .brands_signalled(&m.name)
                            .unwrap()
                            .contains(&"examplebank".to_owned())
                    });
                    assert!(
                        !confirmed_brand || ct.tiles_rescanned.contains(&t),
                        "{what}, liars {liars:?}, seed {seed}: tile {t} has a confirmed-brand \
                         match but was not re-scanned"
                    );
                }
                for t in &ct.tiles_rescanned {
                    assert_eq!(
                        matches_in(&ct, *t),
                        f.honest[*t as usize].matches,
                        "{what}, liars {liars:?}, seed {seed}, tile {t}"
                    );
                }
            }
        }
    }
    assert!(verified >= 48, "only {verified} verified runs");
    // Lies about tiles nobody confirms survive the seeds that do not spot-check their tile,
    // so the property is exercised on records that verified a lie.
    assert!(
        verified_with_all_lying > 0,
        "no verified run with all workers lying"
    );
}

#[test]
fn confirm_brands_must_name_brands_of_the_pinned_table() {
    let f = fx(&[0, 1]);
    let ok = CtPolicy {
        confirm_brands: vec!["paypal".into(), "examplebank".into()],
        ..CtPolicy::default()
    };
    assert!(ok.check_brands(f.engine.evidence()).is_ok());
    let bad = CtPolicy {
        confirm_brands: vec!["paypal".into(), "paypa1".into()],
        ..CtPolicy::default()
    };
    let e = bad.check_brands(f.engine.evidence()).unwrap_err();
    assert!(e.contains("paypa1"), "{e}");
    assert!(
        CtPolicy::default()
            .check_brands(f.engine.evidence())
            .is_ok()
    );
    let too_many = CtPolicy {
        confirm_brands: vec!["paypal".into(); cybermesh_verifier::ct::MAX_CONFIRM_BRANDS + 1],
        ..CtPolicy::default()
    };
    let e = too_many.check_brands(f.engine.evidence()).unwrap_err();
    assert!(e.contains("at most 64"), "{e}");
    // A confirmation is a re-scan proven against the log: it needs `check_log_roots`.
    let unproven = CtPolicy {
        check_log_roots: false,
        ..ok.clone()
    };
    let e = unproven.check_brands(f.engine.evidence()).unwrap_err();
    assert!(e.contains("check_log_roots"), "{e}");
    let off = CtPolicy {
        check_log_roots: false,
        ..CtPolicy::default()
    };
    assert!(
        off.check_brands(f.engine.evidence()).is_ok(),
        "no brands, no rule"
    );
}
