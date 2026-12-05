//! One-time secret-resource pools (EXPERIMENTAL, unaudited).
//!
//! Information-theoretic protocols consume secret material that two parties provisioned ahead
//! of time (one-time-pad bytes, authentication keys). Using any of it twice voids the guarantee.
//! This crate manages such material on disk so that **no byte is ever handed out twice, even
//! across crashes, restarts and concurrent processes**.
//!
//! # What kind of randomness is it?
//!
//! [`Provenance`] separates the kinds, and a pool refuses the ones that cannot support an
//! information-theoretic claim:
//!
//! | Provenance | Meaning | Accepted for |
//! |---|---|---|
//! | `ProvisionedShared` | secret bytes independently provisioned to both parties (courier, ceremony) | pads and authentication keys |
//! | `QuantumShared` | shared secret key from a QKD system | pads and authentication keys |
//! | `LocalSecret` | uniform secret bytes only this party has (OS randomness) | local secrets, never as a shared pad |
//! | `Pseudorandom` | deterministic expansion of a short seed | **never**: refused |
//! | `Public` | known to others | **never**: refused |
//!
//! The crate cannot verify provenance; it records what the operator declares and refuses the
//! declarations that are unsuitable. Local randomness does not become shared secret randomness
//! between remote parties by being stored here.
//!
//! # How a byte is spent
//!
//! 1. Under an exclusive file lock, the cursor is advanced past the requested region and
//!    **synced to disk first** (write-ahead).
//! 2. Only then are the bytes read and the region overwritten with zeros (best-effort erasure).
//! 3. The caller gets a [`Reservation`] that owns the bytes, zeroizes on drop and is not `Clone`.
//!
//! A crash at any point therefore *burns* material instead of re-issuing it. The cursor lives in
//! two checksummed slots written alternately, so a torn write leaves the previous slot intact.
//! If an old cursor is restored, the regions it points to were erased, so the pool fails closed
//! with [`EntropyError::Burned`] rather than issuing zeros or reused bytes.
//!
//! # Authentication slots
//!
//! A pool of purpose [`Purpose::SlottedAuthentication`] is used only in slots of [`AUTH_SLOT_LEN`]
//! bytes: the first half is only ever a hash key, the second only ever a pad. The pool itself keeps
//! its cursor on a slot boundary (it accepts only whole slots of material, rounds witness floors up
//! to a slot and refuses any other cursor), so a byte has the same role for both parties by its
//! offset alone. [`Pool::reserve`] and [`Pool::peek_unspent`] are refused on such a pool.
//!
//! # Restore witnesses
//!
//! A pool is opened either [`Witnessing::Unwitnessed`] or with a [`Witness`] kept outside its
//! directory, which is chosen when it is created and cannot be dropped later. A witnessed pool
//! raises the witness's floor before it advances its cursor, burns forward to the floor when it
//! is opened, and holds the witness record exclusively while open.
//!
//! # Not covered
//!
//! * A restore of the *whole* pool directory from a backup resurrects erased material. An
//!   unwitnessed pool cannot detect it; a witnessed one is protected only as far as its witness
//!   is independent of what was restored (see [`witness`]).
//! * Both parties must consume matching regions in the same order; this crate manages one
//!   party's copy and does not synchronise peers.
//! * Erasure is a file overwrite. Journaling file systems, snapshots and flash wear levelling can
//!   keep old copies.
//! * Reads of the pool are not constant time and the files are not encrypted.

#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub mod witness;
pub use witness::{FileWitness, Mark, Witness, WitnessClaim, WitnessError};

const MAGIC: &[u8; 8] = b"CMEPOOL1";
/// Header of a pool that may only be opened with its witness.
const MAGIC_WITNESSED: &[u8; 8] = b"CMEPOOLW";
const HEADER_LEN: u64 = 8 + 1 + 1 + 16;
const SLOT_LEN: usize = 24;
/// Smallest reservation: erased regions are recognised by being all zero, which is only
/// meaningful (probability 2^-64 by chance) from 8 bytes.
pub const MIN_RESERVATION: usize = 8;
/// Largest single reservation (bounds memory use).
pub const MAX_RESERVATION: usize = 16 << 20;
/// Length of an authentication slot: a key half, then a pad half.
pub const AUTH_SLOT_LEN: usize = 32;
const HALF_SLOT: usize = AUTH_SLOT_LEN / 2;
const SLOT: u64 = AUTH_SLOT_LEN as u64;

/// Failures. None carries secret material.
#[derive(Debug, thiserror::Error)]
pub enum EntropyError {
    #[error("provenance {0:?} cannot supply secret key material")]
    Unsuitable(Provenance),
    #[error("reservation must be {MIN_RESERVATION}..={MAX_RESERVATION} bytes")]
    InvalidLength,
    #[error("pool exhausted: {remaining} bytes remain, {requested} requested")]
    Exhausted { remaining: u64, requested: usize },
    #[error("the requested region was already consumed (erased): refusing to reuse it")]
    Burned,
    #[error("offset {offset} is below the cursor {cursor}: those bytes are spent")]
    AlreadySpent { offset: u64, cursor: u64 },
    #[error("the requested region lies beyond the material provisioned")]
    OutOfRange,
    #[error("pool state is corrupt or does not belong to this pool: {0}")]
    Corrupt(&'static str),
    #[error("pool files are readable by other users")]
    Permissions,
    #[error("pool already exists")]
    Exists,
    #[error(transparent)]
    Witness(#[from] WitnessError),
    #[error("this pool was created with a witness and cannot be used without it")]
    WitnessRequired,
    #[error("this pool was created without a witness")]
    NotWitnessed,
    #[error("the witness is stored inside the pool directory, so a restore would restore it too")]
    WitnessInsidePool,
    #[error("the witness is behind the pool: it was rolled back or replaced")]
    WitnessBehind,
    #[error("a witness lease must be at least 1")]
    InvalidLease,
    #[error("this pool is used in authentication slots only")]
    SlottedPool,
    #[error("this pool is not used in authentication slots")]
    NotSlotted,
    #[error("offset {0} is not on an authentication slot boundary")]
    OffBoundary(u64),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[cfg(test)]
    #[error("injected crash")]
    Injected,
}

/// Where the secret bytes came from. See the crate docs for what each may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Provenance {
    ProvisionedShared = 1,
    QuantumShared = 2,
    LocalSecret = 3,
    Pseudorandom = 4,
    Public = 5,
}

impl Provenance {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::ProvisionedShared,
            2 => Self::QuantumShared,
            3 => Self::LocalSecret,
            4 => Self::Pseudorandom,
            5 => Self::Public,
            _ => return None,
        })
    }
    /// Kinds a pool accepts.
    #[must_use]
    pub fn is_secret(self) -> bool {
        matches!(
            self,
            Self::ProvisionedShared | Self::QuantumShared | Self::LocalSecret
        )
    }
    /// Kinds that are secret AND shared between the two parties (usable as a pad or MAC key
    /// between remote peers).
    #[must_use]
    pub fn is_shared_secret(self) -> bool {
        matches!(self, Self::ProvisionedShared | Self::QuantumShared)
    }
}

/// What the material of a pool may be spent on. Encryption and authentication material come from
/// separate pools: a reservation says which, so a MAC layer can refuse pad bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    Encryption = 1,
    Authentication = 2,
    Local = 3,
    /// Authentication material used in slots of [`AUTH_SLOT_LEN`] bytes with a fixed role for each
    /// half (see the crate docs). A separate purpose so that no other layout can be laid over it.
    SlottedAuthentication = 4,
}

impl Purpose {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Encryption,
            2 => Self::Authentication,
            3 => Self::Local,
            4 => Self::SlottedAuthentication,
            _ => return None,
        })
    }
}

/// 16-byte pool identifier, bound into every state file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PoolId(pub [u8; 16]);

/// Accounting for one pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Bytes of material ever provisioned.
    pub capacity: u64,
    /// Bytes consumed or burned (the cursor).
    pub consumed: u64,
    /// Bytes still available.
    pub remaining: u64,
}

/// Bytes taken from a pool, exactly once. Zeroized on drop; not `Clone`; `Debug` is redacted.
pub struct Reservation {
    pool: PoolId,
    purpose: Purpose,
    half: Option<SlotHalf>,
    offset: u64,
    bytes: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for Reservation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reservation")
            .field("offset", &self.offset)
            .field("len", &self.bytes.len())
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

impl Reservation {
    /// Pool this came from.
    #[must_use]
    pub fn pool(&self) -> PoolId {
        self.pool
    }
    /// What it may be spent on.
    #[must_use]
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }
    /// For half of an authentication slot, which half: a MAC layer refuses the wrong use.
    #[must_use]
    pub fn slot_half(&self) -> Option<SlotHalf> {
        self.half
    }
    /// Position in the pool: two peers must use the same offsets for the same message.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }
    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    /// Never true: reservations are at least [`MIN_RESERVATION`] bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    /// The secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Take the bytes out; the caller becomes responsible for them (still zeroized on drop).
    #[must_use]
    pub fn into_secret(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
}

/// The role a half of an authentication slot has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotHalf {
    /// Only ever a hash key.
    Key,
    /// Only ever a pad.
    Pad,
}

/// One authentication slot, taken from a pool exactly once.
#[derive(Debug)]
pub struct AuthSlot(Reservation);

impl AuthSlot {
    /// Position of the slot in the pool, always a multiple of [`AUTH_SLOT_LEN`].
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.0.offset
    }
    /// Both halves, key first: the material of a one-time tag.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0.bytes
    }
    /// The key half and the pad half, as `Authentication` reservations that record which they are
    /// ([`Reservation::slot_half`]); drop whichever is not needed.
    #[must_use]
    pub fn into_halves(self) -> (Reservation, Reservation) {
        let r = self.0;
        let half = |at: usize, which| Reservation {
            pool: r.pool,
            purpose: Purpose::Authentication,
            half: Some(which),
            offset: r.offset + at as u64,
            bytes: Zeroizing::new(r.bytes[at..at + HALF_SLOT].to_vec()),
        };
        (half(0, SlotHalf::Key), half(HALF_SLOT, SlotHalf::Pad))
    }
}

/// A slot with a zero half is not secret material: it reads as erased.
fn check_halves(slot: &[u8]) -> Result<(), EntropyError> {
    if slot.chunks(HALF_SLOT).any(|h| h.iter().all(|&b| b == 0)) {
        return Err(EntropyError::Burned);
    }
    Ok(())
}

struct Files {
    pool: File,
    cursor: File,
    guard: Option<Guard>,
}

/// Whether a pool is guarded against restores.
#[derive(Clone, Copy)]
pub enum Witnessing<'a> {
    /// No witness: **a restore of the pool directory brings spent material back, undetected.**
    Unwitnessed,
    /// Guarded by `witness`. The floor is raised in multiples of `lease` bytes: a larger lease
    /// writes the witness less often and burns more (less than about one lease) at each restart.
    Witnessed {
        witness: &'a dyn Witness,
        lease: u64,
    },
}

impl core::fmt::Debug for Witnessing<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unwitnessed => f.write_str("Unwitnessed"),
            Self::Witnessed { lease, .. } => f
                .debug_struct("Witnessed")
                .field("lease", lease)
                .finish_non_exhaustive(),
        }
    }
}

/// A witnessed pool's state while open.
struct Guard {
    claim: Box<dyn WitnessClaim>,
    lease: u64,
    /// The cursor as this handle last left it. Only this handle moves it (the claim is
    /// exclusive), so a lower value on disk means the files were rolled back underneath it.
    seen: u64,
    /// Everything below this must be burned as soon as the pool holds it.
    must_reach: u64,
    restores: u64,
}

/// The floor to record before issuing bytes up to `end`: a multiple of `lease` (capped at the
/// pool's size) that is either `end` itself or far enough beyond it to be burned as one region.
fn next_floor(end: u64, lease: u64, cap: u64) -> u64 {
    let min = MIN_RESERVATION as u64;
    let mut f = end.div_ceil(lease).saturating_mul(lease);
    if f != end && f - end < min {
        f = (end + min).div_ceil(lease).saturating_mul(lease);
    }
    let f = f.min(cap);
    if f - end < min { end } else { f }
}

/// A pool of one-time secret material on disk.
pub struct Pool {
    id: PoolId,
    purpose: Purpose,
    provenance: Provenance,
    files: Mutex<Files>,
    #[cfg(test)]
    crash_after_cursor: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    crash_after_witness: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    tear_append: std::sync::atomic::AtomicBool,
}

impl core::fmt::Debug for Pool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pool")
            .field("id", &hex::encode(self.id.0))
            .field("purpose", &self.purpose)
            .field("provenance", &self.provenance)
            .finish_non_exhaustive()
    }
}

fn paths(dir: &Path, id: PoolId) -> (PathBuf, PathBuf) {
    let h = hex::encode(id.0);
    (
        dir.join(format!("{h}.pool")),
        dir.join(format!("{h}.cursor")),
    )
}

fn open_rw(path: &Path, create_new: bool) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true).write(true);
    if create_new {
        o.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

fn check_private(f: &File) -> Result<(), EntropyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if f.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(EntropyError::Permissions);
        }
    }
    let _ = f;
    Ok(())
}

fn slot_check(id: PoolId, seq: u64, cursor: u64) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(b"cybermesh-entropy cursor v1");
    h.update(id.0);
    h.update(seq.to_be_bytes());
    h.update(cursor.to_be_bytes());
    let d = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

fn encode_slot(id: PoolId, seq: u64, cursor: u64) -> [u8; SLOT_LEN] {
    let mut s = [0u8; SLOT_LEN];
    s[..8].copy_from_slice(&seq.to_be_bytes());
    s[8..16].copy_from_slice(&cursor.to_be_bytes());
    s[16..].copy_from_slice(&slot_check(id, seq, cursor));
    s
}

fn decode_slot(id: PoolId, s: &[u8]) -> Option<(u64, u64)> {
    let seq = u64::from_be_bytes(s[..8].try_into().ok()?);
    let cursor = u64::from_be_bytes(s[8..16].try_into().ok()?);
    (s[16..SLOT_LEN] == slot_check(id, seq, cursor)).then_some((seq, cursor))
}

/// The valid slot with the highest sequence number: `(seq, cursor)`.
fn read_cursor(f: &mut File, id: PoolId) -> Result<(u64, u64), EntropyError> {
    let mut buf = [0u8; 2 * SLOT_LEN];
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(&mut buf)
        .map_err(|_| EntropyError::Corrupt("cursor file truncated"))?;
    [&buf[..SLOT_LEN], &buf[SLOT_LEN..]]
        .into_iter()
        .filter_map(|s| decode_slot(id, s))
        .max_by_key(|&(seq, _)| seq)
        .ok_or(EntropyError::Corrupt("no valid cursor slot"))
}

fn write_cursor(f: &mut File, id: PoolId, seq: u64, cursor: u64) -> Result<(), EntropyError> {
    // Alternate slots so a torn write damages only the slot that is not the current maximum.
    let at = (seq % 2) * SLOT_LEN as u64;
    f.seek(SeekFrom::Start(at))?;
    f.write_all(&encode_slot(id, seq, cursor))?;
    f.sync_data()?;
    Ok(())
}

fn check_witnessing(dir: &Path, witnessing: Witnessing<'_>) -> Result<(), EntropyError> {
    match witnessing {
        Witnessing::Unwitnessed => Ok(()),
        Witnessing::Witnessed { lease: 0, .. } => Err(EntropyError::InvalidLease),
        Witnessing::Witnessed { witness, .. } if witness.lies_within(dir) => {
            Err(EntropyError::WitnessInsidePool)
        }
        Witnessing::Witnessed { .. } => Ok(()),
    }
}

/// Overwrite `[from, to)` of the pool's material with zeros (best-effort erasure).
fn erase(pool: &mut File, from: u64, to: u64) -> Result<(), EntropyError> {
    let zeros = [0u8; 4096];
    pool.seek(SeekFrom::Start(HEADER_LEN + from))?;
    let mut left = to - from;
    while left > 0 {
        let n = left.min(zeros.len() as u64);
        pool.write_all(&zeros[..n as usize])?;
        left -= n;
    }
    pool.sync_data()?;
    Ok(())
}

fn capacity(pool: &File) -> Result<u64, EntropyError> {
    pool.metadata()?
        .len()
        .checked_sub(HEADER_LEN)
        .ok_or(EntropyError::Corrupt("pool file truncated"))
}

impl Pool {
    /// Provision a new pool from `material`. Refuses to overwrite and refuses provenances that
    /// cannot supply secret key material.
    ///
    /// # Errors
    /// [`EntropyError::Unsuitable`], [`EntropyError::Exists`], [`EntropyError::InvalidLength`]
    /// for empty material, or an I/O error.
    pub fn create(
        dir: &Path,
        id: PoolId,
        purpose: Purpose,
        provenance: Provenance,
        material: &[u8],
        witnessing: Witnessing<'_>,
    ) -> Result<Self, EntropyError> {
        check_witnessing(dir, witnessing)?;
        if !provenance.is_secret() {
            return Err(EntropyError::Unsuitable(provenance));
        }
        if material.is_empty()
            || (purpose == Purpose::SlottedAuthentication
                && !material.len().is_multiple_of(AUTH_SLOT_LEN))
        {
            return Err(EntropyError::InvalidLength);
        }
        let (pp, cp) = paths(dir, id);
        let mut pool = open_rw(&pp, true).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                EntropyError::Exists
            } else {
                e.into()
            }
        })?;
        let mut cursor = match open_rw(&cp, true) {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_file(&pp);
                return Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
                    EntropyError::Exists
                } else {
                    e.into()
                });
            }
        };
        let mut head = Vec::with_capacity(HEADER_LEN as usize);
        head.extend_from_slice(match witnessing {
            Witnessing::Unwitnessed => MAGIC,
            Witnessing::Witnessed { .. } => MAGIC_WITNESSED,
        });
        head.push(provenance as u8);
        head.push(purpose as u8);
        head.extend_from_slice(&id.0);
        pool.write_all(&head)?;
        pool.write_all(material)?;
        pool.sync_all()?;
        // Slot 1 (seq 1) stays all-zero, which decodes as invalid; slot 0 holds seq 0.
        cursor.write_all(&encode_slot(id, 0, 0))?;
        cursor.write_all(&[0u8; SLOT_LEN])?;
        cursor.sync_all()?;
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        let created = Self::from_parts(id, purpose, provenance, pool, cursor);
        if let Witnessing::Witnessed { witness, lease } = witnessing {
            if let Err(e) = witness.enroll(id) {
                let _ = std::fs::remove_file(&pp);
                let _ = std::fs::remove_file(&cp);
                return Err(e.into());
            }
            created.attach(witness, lease)?;
        }
        Ok(created)
    }

    fn from_parts(
        id: PoolId,
        purpose: Purpose,
        provenance: Provenance,
        pool: File,
        cursor: File,
    ) -> Self {
        Self {
            id,
            purpose,
            provenance,
            files: Mutex::new(Files {
                pool,
                cursor,
                guard: None,
            }),
            #[cfg(test)]
            crash_after_cursor: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            crash_after_witness: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            tear_append: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Open an existing pool, validating the header, the permissions and the cursor.
    ///
    /// # Errors
    /// [`EntropyError::Corrupt`] (fail closed) if the header or cursor state is damaged or
    /// belongs to another pool, [`EntropyError::Permissions`], or an I/O error.
    pub fn open(dir: &Path, id: PoolId, witnessing: Witnessing<'_>) -> Result<Self, EntropyError> {
        check_witnessing(dir, witnessing)?;
        let (pp, cp) = paths(dir, id);
        let mut pool = open_rw(&pp, false)?;
        let cursor = open_rw(&cp, false)?;
        check_private(&pool)?;
        check_private(&cursor)?;
        let mut head = [0u8; HEADER_LEN as usize];
        pool.read_exact(&mut head)
            .map_err(|_| EntropyError::Corrupt("pool header truncated"))?;
        let witnessed = &head[..8] == MAGIC_WITNESSED;
        if !(witnessed || &head[..8] == MAGIC) || head[10..26] != id.0 {
            return Err(EntropyError::Corrupt("bad magic or pool id"));
        }
        match witnessing {
            Witnessing::Unwitnessed if witnessed => return Err(EntropyError::WitnessRequired),
            Witnessing::Witnessed { .. } if !witnessed => return Err(EntropyError::NotWitnessed),
            _ => {}
        }
        let provenance = Provenance::from_u8(head[8])
            .filter(|p| p.is_secret())
            .ok_or(EntropyError::Corrupt("bad provenance"))?;
        let purpose = Purpose::from_u8(head[9]).ok_or(EntropyError::Corrupt("bad purpose"))?;
        let opened = Self::from_parts(id, purpose, provenance, pool, cursor);
        {
            let mut g = opened.lock()?;
            let r = opened.cursor(&mut g.cursor).and_then(|(_, cur)| {
                if cur > opened.capacity(&g.pool)? {
                    return Err(EntropyError::Corrupt("cursor beyond pool"));
                }
                Ok(())
            });
            let _ = g.cursor.unlock();
            r?;
        }
        if let Witnessing::Witnessed { witness, lease } = witnessing {
            opened.attach(witness, lease)?;
        }
        Ok(opened)
    }

    /// Claim the witness record and burn forward to its floor.
    fn attach(&self, witness: &dyn Witness, lease: u64) -> Result<(), EntropyError> {
        let claim = witness.claim(self.id)?;
        let mark = claim.mark();
        let mut g = self.lock()?;
        let r = (|| {
            let (_, cur) = self.cursor(&mut g.cursor)?;
            if cur > mark.floor {
                return Err(EntropyError::WitnessBehind);
            }
            // The floor is capped at the pool's size when it is written and a pool only grows,
            // so a floor beyond the end also shows an older copy.
            let rolled_back = cur < mark.base || mark.floor > self.capacity(&g.pool)?;
            g.guard = Some(Guard {
                claim,
                lease,
                seen: cur,
                must_reach: mark.floor,
                restores: u64::from(rolled_back),
            });
            self.settle(&mut g)
        })();
        let _ = g.cursor.unlock();
        r
    }

    /// Bring a witnessed pool to where its witness and this handle say it must be: detect a
    /// rollback underneath the handle and burn what may not be offered again.
    fn settle(&self, g: &mut Files) -> Result<(), EntropyError> {
        let Files {
            pool,
            cursor,
            guard,
        } = g;
        let Some(guard) = guard else {
            return Ok(());
        };
        let (seq, cur) = self.cursor(cursor)?;
        if cur > guard.claim.mark().floor {
            return Err(EntropyError::Corrupt(
                "cursor passed the witness floor while the claim was held",
            ));
        }
        // Ahead of the handle but within the floor: a cursor write of this handle that reported
        // an error after it landed. Moving forward only burns, so take it.
        guard.seen = guard.seen.max(cur);
        if cur < guard.seen {
            guard.restores += 1;
            guard.must_reach = guard.claim.mark().floor;
        }
        let target = guard.seen.max(guard.must_reach.min(self.capacity(pool)?));
        if cur < target {
            write_cursor(cursor, self.id, seq + 1, target)?;
            erase(pool, cur, target)?;
            // Record the burn, so that a rollback to before it is recognised later.
            let mark = guard.claim.mark();
            guard.claim.raise(Mark {
                base: mark.base.max(target),
                floor: mark.floor.max(target),
            })?;
        }
        guard.seen = target;
        Ok(())
    }

    /// Burn everything that remains, so that the cursor sits at the end of the pool. Used to
    /// follow a peer to the end when what is left is too short for a reservation.
    ///
    /// # Errors
    /// Corrupt state, a witness failure or an I/O error.
    pub fn discard_rest(&self) -> Result<(), EntropyError> {
        let mut g = self.lock()?;
        let r = (|| {
            self.settle(&mut g)?;
            let cap = self.capacity(&g.pool)?;
            self.burn_locked(&mut g, cap)
        })();
        let _ = g.cursor.unlock();
        r
    }

    /// Burn a slotted pool forward to the slot boundary `target`, reading nothing. Does nothing if
    /// the cursor is already there or beyond.
    ///
    /// # Errors
    /// [`EntropyError::NotSlotted`], [`EntropyError::OffBoundary`], [`EntropyError::OutOfRange`]
    /// beyond the provisioned material, corrupt state, a witness failure or an I/O error.
    pub fn burn_slots_to(&self, target: u64) -> Result<(), EntropyError> {
        if self.purpose != Purpose::SlottedAuthentication {
            return Err(EntropyError::NotSlotted);
        }
        if !target.is_multiple_of(SLOT) {
            return Err(EntropyError::OffBoundary(target));
        }
        let mut g = self.lock()?;
        let r = (|| {
            self.settle(&mut g)?;
            if target > self.capacity(&g.pool)? {
                return Err(EntropyError::OutOfRange);
            }
            self.burn_locked(&mut g, target)
        })();
        let _ = g.cursor.unlock();
        r
    }

    /// Advance the cursor to `target` (witness first) and erase what was passed. The caller holds
    /// the lock, has settled, and keeps `target` within the pool.
    fn burn_locked(&self, g: &mut Files, target: u64) -> Result<(), EntropyError> {
        let (seq, cur) = self.cursor(&mut g.cursor)?;
        if cur >= target {
            return Ok(());
        }
        let cap = self.capacity(&g.pool)?;
        if let Some(guard) = &mut g.guard {
            let mark = guard.claim.mark();
            guard.claim.raise(Mark {
                base: mark.base.max(cur),
                floor: mark.floor.max(self.floor_for(target, guard.lease, cap)),
            })?;
        }
        #[cfg(test)]
        if self
            .crash_after_witness
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(EntropyError::Injected);
        }
        write_cursor(&mut g.cursor, self.id, seq + 1, target)?;
        if let Some(guard) = &mut g.guard {
            guard.seen = target;
        }
        erase(&mut g.pool, cur, target)
    }

    /// [`next_floor`], kept on a slot boundary for a slotted pool.
    fn floor_for(&self, end: u64, lease: u64, cap: u64) -> u64 {
        let f = next_floor(end, lease, cap);
        if self.purpose == Purpose::SlottedAuthentication {
            f.next_multiple_of(SLOT).min(cap)
        } else {
            f
        }
    }

    /// Material usable in this pool: for a slotted pool only whole slots count.
    fn capacity(&self, pool: &File) -> Result<u64, EntropyError> {
        let c = capacity(pool)?;
        Ok(if self.purpose == Purpose::SlottedAuthentication {
            c - c % SLOT
        } else {
            c
        })
    }

    /// The cursor, refused if a slotted pool's is off a boundary.
    fn cursor(&self, f: &mut File) -> Result<(u64, u64), EntropyError> {
        let (seq, cur) = read_cursor(f, self.id)?;
        if self.purpose == Purpose::SlottedAuthentication && !cur.is_multiple_of(SLOT) {
            return Err(EntropyError::Corrupt("cursor off a slot boundary"));
        }
        Ok((seq, cur))
    }

    /// True if this pool is guarded by a witness; then its lease in bytes.
    #[must_use]
    pub fn witness_lease(&self) -> Option<u64> {
        let g = self.files.lock().ok()?;
        g.guard.as_ref().map(|w| w.lease)
    }

    /// The witness floor of a witnessed pool.
    #[must_use]
    pub fn witness_floor(&self) -> Option<u64> {
        let g = self.files.lock().ok()?;
        g.guard.as_ref().map(|w| w.claim.mark().floor)
    }

    /// How many times this handle has seen evidence that the pool files were rolled back. A
    /// rollback that stays within the last lease may be neutralised without being counted at
    /// open. Always zero for an unwitnessed pool, which cannot tell.
    #[must_use]
    pub fn restores_detected(&self) -> u64 {
        self.files
            .lock()
            .ok()
            .and_then(|g| g.guard.as_ref().map(|w| w.restores))
            .unwrap_or(0)
    }

    /// Pool id.
    #[must_use]
    pub fn id(&self) -> PoolId {
        self.id
    }
    /// What the material may be spent on.
    #[must_use]
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }
    /// Declared provenance.
    #[must_use]
    pub fn provenance(&self) -> Provenance {
        self.provenance
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Files>, EntropyError> {
        let g = self
            .files
            .lock()
            .map_err(|_| EntropyError::Corrupt("pool poisoned by a panic"))?;
        // Cross-process exclusion; the mutex covers threads sharing this handle.
        g.cursor.lock()?;
        Ok(g)
    }

    /// Current accounting.
    ///
    /// # Errors
    /// Corrupt state or an I/O error.
    pub fn stats(&self) -> Result<Stats, EntropyError> {
        let mut g = self.lock()?;
        let r = (|| {
            self.settle(&mut g)?;
            let (_, consumed) = self.cursor(&mut g.cursor)?;
            let capacity = self.capacity(&g.pool)?;
            Ok(Stats {
                capacity,
                consumed,
                remaining: capacity.saturating_sub(consumed),
            })
        })();
        let _ = g.cursor.unlock();
        r
    }

    /// True when fewer than `low_water` bytes remain: time to replenish.
    ///
    /// # Errors
    /// As [`Pool::stats`].
    pub fn needs_replenishment(&self, low_water: u64) -> Result<bool, EntropyError> {
        Ok(self.stats()?.remaining < low_water)
    }

    /// Take `len` unused bytes, exactly once.
    ///
    /// The cursor is advanced and synced before the bytes are read. If the requested region is
    /// already erased (an old cursor was restored), fails with [`EntropyError::Burned`]; the
    /// cursor stays advanced, so the region is never offered again.
    ///
    /// # Errors
    /// [`EntropyError::InvalidLength`], [`EntropyError::Exhausted`] (cursor unchanged),
    /// [`EntropyError::Burned`], corrupt state or an I/O error.
    pub fn reserve(&self, len: usize) -> Result<Reservation, EntropyError> {
        if self.purpose == Purpose::SlottedAuthentication {
            return Err(EntropyError::SlottedPool);
        }
        if !(MIN_RESERVATION..=MAX_RESERVATION).contains(&len) {
            return Err(EntropyError::InvalidLength);
        }
        let mut g = self.lock()?;
        let r = self.reserve_locked(&mut g, len);
        let _ = g.cursor.unlock();
        r
    }

    /// Take the next authentication slot of a slotted pool, exactly once, as
    /// [`Pool::reserve`] does for other pools.
    ///
    /// # Errors
    /// [`EntropyError::NotSlotted`], and as [`Pool::reserve`]; [`EntropyError::Burned`] also if
    /// either half is all zero.
    pub fn reserve_slot(&self) -> Result<AuthSlot, EntropyError> {
        if self.purpose != Purpose::SlottedAuthentication {
            return Err(EntropyError::NotSlotted);
        }
        let mut g = self.lock()?;
        let r = self.reserve_locked(&mut g, AUTH_SLOT_LEN);
        let _ = g.cursor.unlock();
        let r = r?;
        check_halves(&r.bytes)?;
        Ok(AuthSlot(r))
    }

    fn reserve_locked(&self, g: &mut Files, len: usize) -> Result<Reservation, EntropyError> {
        self.settle(g)?;
        let (seq, cur) = self.cursor(&mut g.cursor)?;
        let cap = self.capacity(&g.pool)?;
        let end =
            cur.checked_add(len as u64)
                .filter(|&e| e <= cap)
                .ok_or(EntropyError::Exhausted {
                    remaining: cap.saturating_sub(cur),
                    requested: len,
                })?;
        // 0. The witness first: it must never be behind the cursor.
        if let Some(guard) = &mut g.guard {
            let mark = guard.claim.mark();
            let gap = mark.floor.checked_sub(end);
            if gap.is_none_or(|g| g != 0 && g < MIN_RESERVATION as u64) {
                guard.claim.raise(Mark {
                    base: cur,
                    floor: self.floor_for(end, guard.lease, cap).max(mark.floor),
                })?;
            }
            #[cfg(test)]
            if self
                .crash_after_witness
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(EntropyError::Injected);
            }
        }
        // 1. Write-ahead: the region is spent from here on, whatever happens next.
        write_cursor(&mut g.cursor, self.id, seq + 1, end)?;
        if let Some(guard) = &mut g.guard {
            guard.seen = end;
        }
        #[cfg(test)]
        if self
            .crash_after_cursor
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(EntropyError::Injected);
        }
        // 2. Read, then erase.
        let mut bytes = Zeroizing::new(vec![0u8; len]);
        g.pool.seek(SeekFrom::Start(HEADER_LEN + cur))?;
        g.pool.read_exact(&mut bytes)?;
        if bytes.iter().all(|&b| b == 0) {
            return Err(EntropyError::Burned);
        }
        g.pool.seek(SeekFrom::Start(HEADER_LEN + cur))?;
        g.pool.write_all(&vec![0u8; len])?;
        g.pool.sync_data()?;
        Ok(Reservation {
            pool: self.id,
            purpose: self.purpose,
            half: None,
            offset: cur,
            bytes,
        })
    }

    /// Read `len` **unspent** bytes at `offset` without consuming them, so that a message the
    /// peer authenticated with a pad it took from its copy of this pool can be verified before
    /// anything is changed.
    ///
    /// **For verification only.** The bytes returned are still unspent: a later [`Pool::reserve`]
    /// can return them again. They must never be used as a pad or key for *sending* or
    /// encrypting; that would reuse material the peer has already used. Refused with
    /// [`EntropyError::AlreadySpent`] below the cursor (spent or erased), with
    /// [`EntropyError::OutOfRange`] beyond the provisioned material, and with
    /// [`EntropyError::Burned`] if the region is erased (all zero).
    ///
    /// # Errors
    /// As above, plus [`EntropyError::InvalidLength`] and I/O errors.
    pub fn peek_unspent(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, EntropyError> {
        if self.purpose == Purpose::SlottedAuthentication {
            return Err(EntropyError::SlottedPool);
        }
        if !(MIN_RESERVATION..=MAX_RESERVATION).contains(&len) {
            return Err(EntropyError::InvalidLength);
        }
        self.peek(offset, len)
    }

    /// Read the **unspent** slot at `offset` of a slotted pool without consuming it, under the
    /// same terms as [`Pool::peek_unspent`]: for verification only.
    ///
    /// # Errors
    /// [`EntropyError::NotSlotted`], [`EntropyError::OffBoundary`], and as
    /// [`Pool::peek_unspent`]; [`EntropyError::Burned`] also if either half is all zero.
    pub fn peek_slot(&self, offset: u64) -> Result<Zeroizing<Vec<u8>>, EntropyError> {
        if self.purpose != Purpose::SlottedAuthentication {
            return Err(EntropyError::NotSlotted);
        }
        if !offset.is_multiple_of(SLOT) {
            return Err(EntropyError::OffBoundary(offset));
        }
        let bytes = self.peek(offset, AUTH_SLOT_LEN)?;
        check_halves(&bytes)?;
        Ok(bytes)
    }

    fn peek(&self, offset: u64, len: usize) -> Result<Zeroizing<Vec<u8>>, EntropyError> {
        let mut g = self.lock()?;
        let r = (|| {
            self.settle(&mut g)?;
            let (_, cursor) = self.cursor(&mut g.cursor)?;
            if offset < cursor {
                return Err(EntropyError::AlreadySpent { offset, cursor });
            }
            let cap = self.capacity(&g.pool)?;
            offset
                .checked_add(len as u64)
                .filter(|&end| end <= cap)
                .ok_or(EntropyError::OutOfRange)?;
            let mut bytes = Zeroizing::new(vec![0u8; len]);
            g.pool.seek(SeekFrom::Start(HEADER_LEN + offset))?;
            g.pool.read_exact(&mut bytes)?;
            if bytes.iter().all(|&b| b == 0) {
                return Err(EntropyError::Burned);
            }
            Ok(bytes)
        })();
        let _ = g.cursor.unlock();
        r
    }

    fn append(&self, pool: &mut File, material: &[u8]) -> Result<(), EntropyError> {
        pool.seek(SeekFrom::End(0))?;
        #[cfg(test)]
        if self
            .tear_append
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            pool.write_all(&material[..material.len() / 2])?;
            return Err(EntropyError::Injected);
        }
        pool.write_all(material)?;
        pool.sync_all()?;
        Ok(())
    }

    /// Append freshly provisioned material. Both peers must append identical bytes in the same
    /// order; this crate does not check that.
    ///
    /// # Errors
    /// [`EntropyError::InvalidLength`] for empty material, or an I/O error.
    pub fn replenish(&self, material: &[u8]) -> Result<(), EntropyError> {
        if material.is_empty()
            || (self.purpose == Purpose::SlottedAuthentication
                && !material.len().is_multiple_of(AUTH_SLOT_LEN))
        {
            return Err(EntropyError::InvalidLength);
        }
        let mut g = self.lock()?;
        let r = (|| {
            // A slotted pool appends at the end of its last whole slot: part of a slot left by an
            // earlier interrupted append is dropped, or every later slot would be shifted.
            if self.purpose == Purpose::SlottedAuthentication {
                let whole = HEADER_LEN + self.capacity(&g.pool)?;
                g.pool.set_len(whole)?;
            }
            let before = g.pool.metadata()?.len();
            let appended = self.append(&mut g.pool, material);
            if appended.is_err() {
                // Take back what was written, so that a retry does not repeat or shift bytes.
                let _ = g.pool.set_len(before);
                let _ = g.pool.sync_all();
            }
            appended
        })();
        let _ = g.cursor.unlock();
        r
    }
}

#[cfg(test)]
mod slot_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod witness_tests;
