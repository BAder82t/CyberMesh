//! Claims on a pool (`docs/trust-fabric/design-lanes.md`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::time::{Duration, Instant};

const ID: PoolId = PoolId([42; 16]);
const OTHER: PoolId = PoolId([43; 16]);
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

#[test]
fn a_claim_is_exclusive_until_it_is_dropped() {
    let d = tempfile::tempdir().unwrap();
    let p = create(d.path(), ID);
    let q = reopen(d.path(), ID);
    let held = p.claim().unwrap();
    assert!(matches!(q.claim(), Err(EntropyError::Claimed)));
    assert!(matches!(p.claim(), Err(EntropyError::Claimed)));
    drop(held);
    let _held = q.claim().unwrap();
    assert!(matches!(p.claim(), Err(EntropyError::Claimed)));
}

#[test]
fn a_claim_does_not_stop_other_handles_and_holds_no_data() {
    let d = tempfile::tempdir().unwrap();
    let p = create(d.path(), ID);
    let _held = p.claim().unwrap();
    let q = reopen(d.path(), ID);
    q.reserve(8).unwrap();
    assert_eq!(p.stats().unwrap().consumed, 8);
    let file = d.path().join(format!("{}.claim", hex::encode(ID.0)));
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "claim file readable by others: {mode:o}");
    }
}

#[test]
fn claims_on_different_pools_in_one_directory_are_independent() {
    let d = tempfile::tempdir().unwrap();
    let (p, q) = (create(d.path(), ID), create(d.path(), OTHER));
    let _a = p.claim().unwrap();
    let _b = q.claim().unwrap();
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
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "claim_tests::claim_holder",
                "--ignored",
                "--test-threads=1",
            ])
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

#[test]
fn a_removed_claim_file_fails_the_claim_and_is_not_made_again() {
    let d = tempfile::tempdir().unwrap();
    let p = create(d.path(), ID);
    let file = d.path().join(format!("{}.claim", hex::encode(ID.0)));
    let held = p.claim().unwrap();
    // Removed under a live holder, as a clean-up of lock files would.
    std::fs::remove_file(&file).unwrap();
    let q = reopen(d.path(), ID);
    assert!(matches!(q.claim(), Err(EntropyError::ClaimMissing)));
    drop(held);
    assert!(matches!(q.claim(), Err(EntropyError::ClaimMissing)));
    assert!(!file.exists());
}

#[cfg(unix)]
#[test]
fn a_claim_file_others_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let p = create(d.path(), ID);
    let file = d.path().join(format!("{}.claim", hex::encode(ID.0)));
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(p.claim(), Err(EntropyError::Permissions)));
}

#[cfg(unix)]
#[test]
fn a_claim_file_that_is_a_symlink_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let p = create(d.path(), ID);
    let file = d.path().join(format!("{}.claim", hex::encode(ID.0)));
    let elsewhere = d.path().join("elsewhere");
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
    assert!(matches!(p.claim(), Err(EntropyError::Corrupt(_))));
    assert!(!elsewhere.exists(), "nothing is made where the link points");
}

#[cfg(unix)]
#[test]
fn a_pool_in_a_read_only_directory_can_still_be_claimed() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    drop(create(d.path(), ID));
    struct Writable<'a>(&'a Path);
    impl Drop for Writable<'_> {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
        }
    }
    let _restore = Writable(d.path());
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let p = reopen(d.path(), ID);
    let _held = p.claim().unwrap();
}

#[test]
fn a_pool_opened_by_a_relative_path_claims_in_its_own_directory() {
    let d = tempfile::tempdir().unwrap();
    drop(create(d.path(), ID));
    // The same directory, named relative to the working directory.
    let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
    let mut relative = PathBuf::new();
    for _ in cwd.components().skip(1) {
        relative.push("..");
    }
    let absolute = d.path().canonicalize().unwrap();
    relative.push(absolute.strip_prefix("/").unwrap());
    let p = reopen(&relative, ID);
    assert_eq!(p.dir, absolute);
    let _held = p.claim().unwrap();
}
