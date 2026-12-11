//! Restore witnesses (EXPERIMENTAL, unaudited).
//!
//! A pool directory is the only record of what was spent from it, so restoring it from a backup
//! brings the spent material back. A **witness** keeps a second, tiny record somewhere else: for
//! each pool a [`Mark`] whose `floor` no issued byte ever lies beyond. The pool raises the floor
//! before it advances its cursor, and burns forward to it when it is opened.
//!
//! **A witness protects only against what does not roll it back too.** [`FileWitness`] in a
//! directory outside the backup set covers a restore or copy of the pool directory, and a pool
//! refuses a witness on its own file system, so a snapshot or rollback of that file system does not
//! take both. It does **not** cover a rollback of the whole disk or a virtual-machine snapshot that
//! includes the witness's file system too, an attacker who can write it, or a witness that lies.
//! See `docs/trust-fabric/design-restore-witness.md`.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::PoolId;

const SLOT_LEN: usize = 32;

/// Failures of a witness. Every one of them stops the pool from being used.
#[derive(Debug, thiserror::Error)]
pub enum WitnessError {
    #[error("the witness has no record for this pool")]
    Missing,
    #[error("the witness already has a record for this pool")]
    Exists,
    #[error("the witness record is held by another open pool")]
    Busy,
    #[error("the witness record is corrupt")]
    Corrupt,
    #[error("a witness record must never be lowered")]
    Lowered,
    #[error("witness files are readable by other users")]
    Permissions,
    #[error("witness io error: {0}")]
    Io(#[from] std::io::Error),
}

/// What a witness remembers for one pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Mark {
    /// The pool's cursor can never legitimately be below this, even after a crash: a cursor
    /// below it shows the pool was rolled back.
    pub base: u64,
    /// No byte at or beyond this offset has been issued.
    pub floor: u64,
}

/// A record of how far each pool has been spent, kept outside the pool's own files.
pub trait Witness {
    /// Create the record for a new pool, at zero.
    ///
    /// # Errors
    /// [`WitnessError::Exists`] if there is one already, or a storage failure.
    fn enroll(&self, pool: PoolId) -> Result<(), WitnessError>;

    /// Take **exclusive** hold of a pool's record for as long as the returned claim lives.
    ///
    /// # Errors
    /// [`WitnessError::Missing`], [`WitnessError::Busy`], [`WitnessError::Corrupt`] or a storage
    /// failure.
    fn claim(&self, pool: PoolId) -> Result<Box<dyn WitnessClaim>, WitnessError>;

    /// True if the witness keeps its records in or under `dir`, where whatever restores the pool
    /// would restore them too. Every witness must answer: a pool refuses one that says `true`, and
    /// one that cannot tell should say `true`.
    fn lies_within(&self, dir: &Path) -> bool;

    /// True if the witness keeps its records on the same file system as `dir`, where a snapshot or
    /// rollback of that file system would take them with the pool. Every witness must answer: a
    /// pool refuses one that says `true`, and one that cannot tell should say `true`.
    fn shares_file_system_with(&self, dir: &Path) -> bool;
}

/// Exclusive hold of one pool's record.
pub trait WitnessClaim: Send {
    /// The current record.
    fn mark(&self) -> Mark;

    /// Replace the record. Durable before it returns.
    ///
    /// # Errors
    /// [`WitnessError::Lowered`] if either value would go down or `base` would pass `floor`, or a
    /// storage failure.
    fn raise(&mut self, to: Mark) -> Result<(), WitnessError>;
}

/// A witness kept as one small file per pool in a directory.
///
/// The directory must not be part of whatever backs up or restores the pool directory, and must be
/// on another file system than the pool's: a pool refuses it otherwise. Where the file system of a
/// path cannot be told (on platforms other than Unix, or when a path cannot be read), the two are
/// taken to be the same.
#[derive(Debug, Clone)]
pub struct FileWitness {
    dir: PathBuf,
    /// Set only by [`FileWitness::open_on_pool_file_system`].
    on_pool_file_system: bool,
}

impl FileWitness {
    /// Use `dir`, which must exist.
    ///
    /// # Errors
    /// If `dir` cannot be resolved or is not a directory.
    pub fn open(dir: &Path) -> Result<Self, WitnessError> {
        let dir = dir.canonicalize()?;
        if !dir.is_dir() {
            return Err(std::io::Error::from(std::io::ErrorKind::NotADirectory).into());
        }
        Ok(Self {
            dir,
            on_pool_file_system: false,
        })
    }

    /// As [`FileWitness::open`], for a witness that may share its pool's file system: a snapshot or
    /// rollback of that file system takes both, and the witness then detects nothing. Only in tests
    /// and with the `unprotected-pools` feature, for tests that keep pool and witness in temporary
    /// directories.
    ///
    /// # Errors
    /// As [`FileWitness::open`].
    #[cfg(any(test, feature = "unprotected-pools"))]
    pub fn open_on_pool_file_system(dir: &Path) -> Result<Self, WitnessError> {
        Ok(Self {
            on_pool_file_system: true,
            ..Self::open(dir)?
        })
    }

    fn path(&self, pool: PoolId) -> PathBuf {
        self.dir.join(format!("{}.floor", hex::encode(pool.0)))
    }
}

fn check(pool: PoolId, seq: u64, mark: Mark) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(b"cybermesh-entropy witness v1");
    h.update(pool.0);
    h.update(seq.to_be_bytes());
    h.update(mark.base.to_be_bytes());
    h.update(mark.floor.to_be_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&h.finalize()[..8]);
    out
}

fn encode(pool: PoolId, seq: u64, mark: Mark) -> [u8; SLOT_LEN] {
    let mut s = [0u8; SLOT_LEN];
    s[..8].copy_from_slice(&seq.to_be_bytes());
    s[8..16].copy_from_slice(&mark.base.to_be_bytes());
    s[16..24].copy_from_slice(&mark.floor.to_be_bytes());
    s[24..].copy_from_slice(&check(pool, seq, mark));
    s
}

fn decode(pool: PoolId, s: &[u8]) -> Option<(u64, Mark)> {
    let word = |at: usize| Some(u64::from_be_bytes(s.get(at..at + 8)?.try_into().ok()?));
    let seq = word(0)?;
    let mark = Mark {
        base: word(8)?,
        floor: word(16)?,
    };
    (s.get(24..SLOT_LEN)? == check(pool, seq, mark)).then_some((seq, mark))
}

impl Witness for FileWitness {
    fn enroll(&self, pool: PoolId) -> Result<(), WitnessError> {
        let mut o = OpenOptions::new();
        o.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(self.path(pool)).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                WitnessError::Exists
            } else {
                e.into()
            }
        })?;
        let written = (|| {
            f.write_all(&encode(pool, 0, Mark::default()))?;
            f.write_all(&[0u8; SLOT_LEN])?;
            f.sync_all()?;
            File::open(&self.dir)?.sync_all()
        })();
        if written.is_err() {
            // Leave no half-made record that would block creating the pool again.
            let _ = std::fs::remove_file(self.path(pool));
        }
        Ok(written?)
    }

    fn claim(&self, pool: PoolId) -> Result<Box<dyn WitnessClaim>, WitnessError> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.path(pool))
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    WitnessError::Missing
                } else {
                    e.into()
                }
            })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if file.metadata()?.permissions().mode() & 0o077 != 0 {
                return Err(WitnessError::Permissions);
            }
        }
        file.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => WitnessError::Busy,
            TryLockError::Error(e) => e.into(),
        })?;
        let mut buf = [0u8; 2 * SLOT_LEN];
        file.read_exact(&mut buf)
            .map_err(|_| WitnessError::Corrupt)?;
        let (seq, mark) = [&buf[..SLOT_LEN], &buf[SLOT_LEN..]]
            .into_iter()
            .filter_map(|s| decode(pool, s))
            .max_by_key(|&(seq, _)| seq)
            .ok_or(WitnessError::Corrupt)?;
        Ok(Box::new(FileClaim {
            file,
            pool,
            seq,
            mark,
        }))
    }

    fn lies_within(&self, dir: &Path) -> bool {
        // Fail closed: a directory that cannot be resolved is treated as containing the witness.
        dir.canonicalize().map_or(true, |d| self.dir.starts_with(d))
    }

    fn shares_file_system_with(&self, dir: &Path) -> bool {
        // Fail closed: a file system that cannot be told is treated as the same one.
        !self.on_pool_file_system && same_file_system(&self.dir, dir).unwrap_or(true)
    }
}

/// Whether `a` and `b` lie on the same file system (the same device), or `None` if that cannot be
/// told.
#[cfg(unix)]
fn same_file_system(a: &Path, b: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let dev = |p: &Path| std::fs::metadata(p).ok().map(|m| m.dev());
    Some(dev(a)? == dev(b)?)
}

#[cfg(not(unix))]
fn same_file_system(_: &Path, _: &Path) -> Option<bool> {
    None
}

struct FileClaim {
    file: File,
    pool: PoolId,
    seq: u64,
    mark: Mark,
}

impl WitnessClaim for FileClaim {
    fn mark(&self) -> Mark {
        self.mark
    }

    fn raise(&mut self, to: Mark) -> Result<(), WitnessError> {
        if to.base < self.mark.base || to.floor < self.mark.floor || to.base > to.floor {
            return Err(WitnessError::Lowered);
        }
        if to == self.mark {
            return Ok(());
        }
        let seq = self.seq + 1;
        // Alternate slots so a torn write leaves the previous record readable.
        self.file
            .seek(SeekFrom::Start((seq % 2) * SLOT_LEN as u64))?;
        self.file.write_all(&encode(self.pool, seq, to))?;
        self.file.sync_data()?;
        self.seq = seq;
        self.mark = to;
        Ok(())
    }
}
