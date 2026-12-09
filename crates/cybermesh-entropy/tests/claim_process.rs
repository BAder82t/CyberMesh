//! A claim held by another process (`docs/trust-fabric/design-lanes.md`).
//!
//! This is its own test binary on purpose. A claim is an `flock` lock on an open file
//! description, and it ends only when every descriptor of that description is closed. A thread
//! that starts a child process while another thread holds a claim gives the child a copy of the
//! claim's descriptor until the child calls `exec`, so a claim dropped in that window is still
//! held. Tests that drop a claim or a witnessed pool and take it again at once could then fail
//! with `Busy` or `Claimed` under load. Here no other test shares the process with the spawner.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use cybermesh_entropy::{EntropyError, Pool, PoolId, Provenance, Purpose, Witnessing};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ID: PoolId = PoolId([42; 16]);
const HOLDER: &str = "CYBERMESH_CLAIM_HOLDER";

fn create(dir: &Path, id: PoolId) -> Pool {
    let material: Vec<u8> = (1..=255u8).cycle().take(4096).collect();
    Pool::create(
        dir,
        id,
        Purpose::Encryption,
        Provenance::ProvisionedShared,
        &material,
        Witnessing::Unwitnessed,
    )
    .unwrap()
}

fn reopen(dir: &Path, id: PoolId) -> Pool {
    Pool::open(dir, id, Witnessing::Unwitnessed).unwrap()
}

/// A child process, killed when this is dropped so that a failing test does not leave it running.
struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_claim_held_by_a_process_that_dies_is_released() {
    let d = tempfile::tempdir().unwrap();
    let p = create(d.path(), ID);
    let log = d.path().join("child.log");
    // This test binary is the child: it runs only `claim_holder`.
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "claim_holder", "--ignored", "--test-threads=1"])
            .env(HOLDER, d.path())
            .stdout(std::process::Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let held = d.path().join("held");
    let start = Instant::now();
    while !held.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the child never took its claim: {}",
            std::fs::read_to_string(&log).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(matches!(p.claim(), Err(EntropyError::Claimed)));
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let _mine = p.claim().unwrap();
}

/// Run only as the child of `a_claim_held_by_a_process_that_dies_is_released`: takes the claim,
/// says so, and waits to be killed.
#[test]
#[ignore = "started as a child process by a_claim_held_by_a_process_that_dies_is_released"]
fn claim_holder() {
    let Some(dir) = std::env::var_os(HOLDER) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let p = reopen(&dir, ID);
    let _held = p.claim().unwrap();
    std::fs::write(dir.join("held"), b"").unwrap();
    std::thread::sleep(Duration::from_secs(60));
}
