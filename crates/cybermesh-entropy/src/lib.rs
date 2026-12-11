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
//! 2. Only then are the bytes read and the region overwritten with zeros (best-effort erasure),
//!    and synced.
//! 3. The caller gets a [`Reservation`] that owns the bytes, zeroizes on drop and is not `Clone`.
//!
//! A crash at any point therefore *burns* material instead of re-issuing it. The cursor lives in
//! two checksummed slots written alternately, so a torn write leaves the previous slot intact.
//!
//! A pool that is not slotted is used in whole **words** of [`WORD_LEN`] bytes: material,
//! reservations, reads and the cursor are all multiples of it. A region that holds any word that
//! is all zero reads as erased and is refused ([`EntropyError::Burned`]). So if an old cursor is
//! restored, every region it would offer that holds a byte already issued is refused, however
//! the region is cut: issued bytes are erased before they are returned, in whole words
//! (`docs/trust-fabric/design-erased-words.md`).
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
//! A pool is opened with a [`Witness`] kept outside its directory and off its file system, which
//! is chosen when it is created and cannot be dropped later. An unwitnessed pool
//! (`Witnessing::Unwitnessed`) exists only in tests and with the `unprotected-pools` feature: a
//! restore of it brings spent material back, undetected. A witnessed pool
//! raises the witness's floor before it advances its cursor, burns forward to the floor when it
//! is opened, and holds the witness record exclusively while open.
//!
//! # Replenishment
//!
//! [`Pool::replenish`] appends a batch that starts at an offset the caller names, the same for
//! both peers. Next to the cursor, the cursor file records the length of the committed material,
//! and that length is moved past a batch only after the batch is synced, so a crash leaves the
//! batch in the pool whole or not at all. Repeating the call with the same offset and batch finds
//! it present instead of appending it twice. Bytes that an interrupted attempt left past the
//! committed end are used only if they are the start of the same batch: a replenishment never
//! overwrites anything already in the pool file (`docs/trust-fabric/design-replenish.md`).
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
//! * Durability rests on the platform's sync: storage that loses or reorders synced writes, or tears
//!   a write inside a 512-byte sector, is not covered, and nothing has been tested against power
//!   loss.

#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub mod witness;
pub use witness::{FileWitness, Mark, Witness, WitnessClaim, WitnessError};

const MAGIC: &[u8; 8] = b"CMEPOOL3";
/// Header of a pool that may only be opened with its witness.
const MAGIC_WITNESSED: &[u8; 8] = b"CMEPOLW3";
/// Headers of earlier formats, refused. In the first, capacity was the file length, so that an
/// interrupted replenishment was counted and could be issued; in the second, a pool that is not
/// slotted could have cursors off a word boundary, behind which erased bytes are not recognised.
const OLD_MAGICS: [&[u8; 8]; 4] = [b"CMEPOOL1", b"CMEPOOLW", b"CMEPOOL2", b"CMEPOLW2"];
/// Magic, provenance, purpose, pool id, then zero bytes up to 32. Material starts at a multiple of
/// 32 in the file, so that sector (512-byte) and page boundaries fall on slot and word boundaries,
/// and an erasure cut short by storage leaves every word erased or untouched.
const HEADER_LEN: u64 = 32;
const HEADER_USED: usize = 8 + 1 + 1 + 16;
/// One slot of the cursor record: sequence number, cursor, committed length, check.
const SLOT_LEN: usize = 32;
/// Pool material read for a comparison is read in pieces of this size.
const CHUNK: usize = 64 << 10;
/// A pool that is not slotted is used in whole words of this many bytes. A word that is all zero
/// reads as erased, which uniform material is by chance with probability 2^-64.
pub const WORD_LEN: usize = 8;
const WORD: u64 = WORD_LEN as u64;
/// Smallest reservation: one word.
pub const MIN_RESERVATION: usize = WORD_LEN;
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
    #[error("the pool is claimed by another holder")]
    Claimed,
    #[error("the pool's claim file is missing: it is made with the pool and must not be removed")]
    ClaimMissing,
    #[error("the witness is stored inside the pool directory, so a restore would restore it too")]
    WitnessInsidePool,
    #[error(
        "the witness is on the pool's file system, so a snapshot or rollback of it would take both"
    )]
    WitnessOnPoolFileSystem,
    #[error("the witness is behind the pool: it was rolled back or replaced")]
    WitnessBehind,
    #[error("a witness lease must be at least 1")]
    InvalidLease,
    #[error("this pool is used in authentication slots only")]
    SlottedPool,
    #[error("this pool is not used in authentication slots")]
    NotSlotted,
    #[error("offset {0} is not on a slot or word boundary")]
    OffBoundary(u64),
    #[error("the batch starts at {at}, but the pool's committed material ends at {committed}")]
    CapacityMismatch { at: u64, committed: u64 },
    #[error("the pool holds other material where this batch would lie")]
    NotThisBatch,
    #[error("the pool file holds {len} uncommitted bytes that are not the start of this batch")]
    UncommittedTail { len: u64 },
    #[error(
        "the uncommitted bytes may be erased material behind a rolled-back cursor record: kept"
    )]
    TailMayBeErased,
    #[error(
        "pool of an earlier format, which cannot tell committed material from an interrupted \
         replenishment: provision it again"
    )]
    OldFormat,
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

/// What [`Pool::replenish`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replenished {
    /// The batch was appended and committed by this call.
    Appended,
    /// The batch was already in the pool (an earlier attempt committed it): nothing was added.
    AlreadyPresent,
}

/// Test hook: where a replenishment stops, as if the process died there or, for the `Error`
/// steps, as if a write reported an error.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Crash {
    /// Half of what is left of the batch is written, then the write reports an error.
    ErrorInBatch = 1,
    /// Half of what is left of the batch is written, then the process dies.
    InBatch,
    /// The batch is written and synced, then the process dies.
    AfterBatch,
    /// Half of the new record slot is written, then the process dies.
    InRecord,
    /// The record is written and synced, then its write reports an error.
    ErrorAfterRecord,
    /// The record is written and synced, then the process dies.
    AfterRecord,
    /// A discard has overwritten the tail and synced it, then the process dies.
    AfterDiscardFill,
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

/// The unit a pool of `purpose` is used in: a slot, or a word.
fn unit_of(purpose: Purpose) -> u64 {
    if purpose == Purpose::SlottedAuthentication {
        SLOT
    } else {
        WORD
    }
}

/// True if any word of `bytes` (which starts on a word boundary) is all zero: erased.
fn holds_erased_word(bytes: &[u8]) -> bool {
    bytes.chunks(WORD_LEN).any(|w| w.iter().all(|&b| b == 0))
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
    /// Only in tests and with the `unprotected-pools` feature, for tests and demonstrations of the
    /// restore attacks; no build that leaves the feature off can name it.
    #[cfg(any(test, feature = "unprotected-pools"))]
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
            #[cfg(any(test, feature = "unprotected-pools"))]
            Self::Unwitnessed => f.write_str("Unwitnessed"),
            Self::Witnessed { lease, .. } => f
                .debug_struct("Witnessed")
                .field("lease", lease)
                .finish_non_exhaustive(),
        }
    }
}

impl<'a> Witnessing<'a> {
    /// The witness and its lease, if there is one.
    fn guard(self) -> Option<(&'a dyn Witness, u64)> {
        match self {
            #[cfg(any(test, feature = "unprotected-pools"))]
            Self::Unwitnessed => None,
            Self::Witnessed { witness, lease } => Some((witness, lease)),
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
    dir: PathBuf,
    purpose: Purpose,
    provenance: Provenance,
    files: Mutex<Files>,
    #[cfg(test)]
    crash_after_cursor: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    crash_after_witness: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    crash: std::sync::atomic::AtomicU8,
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

/// A held claim on a pool ([`Pool::claim`]). Dropping it releases the claim.
#[derive(Debug)]
#[must_use = "the claim is released when this is dropped"]
pub struct Claim {
    _file: File,
}

fn claim_path(dir: &Path, id: PoolId) -> PathBuf {
    dir.join(format!("{}.claim", hex::encode(id.0)))
}

/// Make the claim file of a new pool, private to its owner. It holds no data. One left by an
/// earlier pool of the same id is kept.
fn make_claim_file(path: &Path) -> std::io::Result<()> {
    let mut o = OpenOptions::new();
    o.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.sync_all()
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

/// The cursor record. Cursor and committed length are always written together, so a torn write
/// falls back to a slot in which the two agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Record {
    seq: u64,
    /// Everything below this offset is spent or burned.
    cursor: u64,
    /// The pool's material ends here. Bytes after it in the pool file are an uncommitted tail:
    /// never counted, never issued.
    committed: u64,
}

impl Record {
    /// The record that follows this one, with `cursor` and `committed`.
    fn next(self, cursor: u64, committed: u64) -> Result<Self, EntropyError> {
        let seq = self
            .seq
            .checked_add(1)
            .ok_or(EntropyError::Corrupt("cursor record sequence exhausted"))?;
        Ok(Self {
            seq,
            cursor,
            committed,
        })
    }
}

fn record_check(id: PoolId, r: Record) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(b"cybermesh-entropy cursor v2");
    h.update(id.0);
    h.update(r.seq.to_be_bytes());
    h.update(r.cursor.to_be_bytes());
    h.update(r.committed.to_be_bytes());
    let d = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

fn encode_record(id: PoolId, r: Record) -> [u8; SLOT_LEN] {
    let mut s = [0u8; SLOT_LEN];
    s[..8].copy_from_slice(&r.seq.to_be_bytes());
    s[8..16].copy_from_slice(&r.cursor.to_be_bytes());
    s[16..24].copy_from_slice(&r.committed.to_be_bytes());
    s[24..].copy_from_slice(&record_check(id, r));
    s
}

fn decode_record(id: PoolId, s: &[u8]) -> Option<Record> {
    let word = |at: usize| Some(u64::from_be_bytes(s.get(at..at + 8)?.try_into().ok()?));
    let r = Record {
        seq: word(0)?,
        cursor: word(8)?,
        committed: word(16)?,
    };
    (s.get(24..SLOT_LEN)? == record_check(id, r)).then_some(r)
}

/// The valid slot with the highest sequence number.
fn read_record(f: &mut File, id: PoolId) -> Result<Record, EntropyError> {
    let mut buf = [0u8; 2 * SLOT_LEN];
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(&mut buf)
        .map_err(|_| EntropyError::Corrupt("cursor file truncated"))?;
    let r = [&buf[..SLOT_LEN], &buf[SLOT_LEN..]]
        .into_iter()
        .filter_map(|s| decode_record(id, s))
        .max_by_key(|r| r.seq)
        .ok_or(EntropyError::Corrupt("no valid cursor slot"))?;
    if r.cursor > r.committed {
        return Err(EntropyError::Corrupt(
            "cursor beyond the committed material",
        ));
    }
    Ok(r)
}

fn write_record(f: &mut File, id: PoolId, r: Record) -> Result<(), EntropyError> {
    // Alternate slots so a torn write damages only the slot that is not the current maximum.
    let at = (r.seq % 2) * SLOT_LEN as u64;
    f.seek(SeekFrom::Start(at))?;
    f.write_all(&encode_record(id, r))?;
    f.sync_data()?;
    Ok(())
}

fn check_witnessing(dir: &Path, witnessing: Witnessing<'_>) -> Result<(), EntropyError> {
    match witnessing {
        #[cfg(any(test, feature = "unprotected-pools"))]
        Witnessing::Unwitnessed => Ok(()),
        Witnessing::Witnessed { lease: 0, .. } => Err(EntropyError::InvalidLease),
        Witnessing::Witnessed { witness, .. } if witness.lies_within(dir) => {
            Err(EntropyError::WitnessInsidePool)
        }
        Witnessing::Witnessed { witness, .. } if witness.shares_file_system_with(dir) => {
            Err(EntropyError::WitnessOnPoolFileSystem)
        }
        Witnessing::Witnessed { .. } => Ok(()),
    }
}

/// Overwrite `[from, to)` of the pool's material with zeros (best-effort erasure).
fn erase(pool: &mut File, from: u64, to: u64) -> Result<(), EntropyError> {
    fill(pool, from, to, 0)
}

/// Overwrite `[from, to)` of the pool's material with `byte`, and sync.
fn fill(pool: &mut File, from: u64, to: u64, byte: u8) -> Result<(), EntropyError> {
    let block = [byte; 4096];
    pool.seek(SeekFrom::Start(HEADER_LEN + from))?;
    let mut left = to - from;
    while left > 0 {
        let n = left.min(block.len() as u64);
        pool.write_all(&block[..n as usize])?;
        left -= n;
    }
    pool.sync_data()?;
    Ok(())
}

fn file_len(pool: &File) -> Result<u64, EntropyError> {
    Ok(pool.metadata()?.len())
}

/// True if the pool holds `expect` at material offset `from`. The whole range is read and
/// compared; the copies read are zeroized.
fn holds(pool: &mut File, from: u64, expect: &[u8]) -> Result<bool, EntropyError> {
    pool.seek(SeekFrom::Start(HEADER_LEN + from))?;
    let mut buf = Zeroizing::new(vec![0u8; CHUNK.min(expect.len())]);
    let mut same = true;
    for want in expect.chunks(CHUNK) {
        let got = &mut buf[..want.len()];
        pool.read_exact(got)?;
        same &= *got == *want;
    }
    Ok(same)
}

/// True if `len` bytes of material from `from` contain [`MIN_RESERVATION`] zero bytes in a row,
/// as every erased region does.
fn has_zero_run(pool: &mut File, from: u64, len: u64) -> Result<bool, EntropyError> {
    pool.seek(SeekFrom::Start(HEADER_LEN + from))?;
    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    let (mut left, mut run) = (len, 0usize);
    while left > 0 {
        let n = usize::try_from(left.min(CHUNK as u64)).unwrap_or(CHUNK);
        pool.read_exact(&mut buf[..n])?;
        for &b in &buf[..n] {
            run = if b == 0 { run + 1 } else { 0 };
            if run >= MIN_RESERVATION {
                return Ok(true);
            }
        }
        left -= n as u64;
    }
    Ok(false)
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
        if material.is_empty() || !(material.len() as u64).is_multiple_of(unit_of(purpose)) {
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
            #[cfg(any(test, feature = "unprotected-pools"))]
            Witnessing::Unwitnessed => MAGIC,
            Witnessing::Witnessed { .. } => MAGIC_WITNESSED,
        });
        head.push(provenance as u8);
        head.push(purpose as u8);
        head.extend_from_slice(&id.0);
        head.resize(HEADER_LEN as usize, 0);
        pool.write_all(&head)?;
        pool.write_all(material)?;
        pool.sync_all()?;
        // Slot 1 (seq 1) stays all-zero, which decodes as invalid; slot 0 holds seq 0.
        let first = Record {
            seq: 0,
            cursor: 0,
            committed: material.len() as u64,
        };
        cursor.write_all(&encode_record(id, first))?;
        cursor.write_all(&[0u8; SLOT_LEN])?;
        cursor.sync_all()?;
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        let created = Self::from_parts(id, &dir.canonicalize()?, purpose, provenance, pool, cursor);
        if let Some((witness, lease)) = witnessing.guard() {
            if let Err(e) = witness.enroll(id) {
                let _ = std::fs::remove_file(&pp);
                let _ = std::fs::remove_file(&cp);
                return Err(e.into());
            }
            created.attach(witness, lease)?;
        }
        // The claim file is made with the pool, and only then: a claim never makes it again.
        make_claim_file(&claim_path(dir, id))?;
        Ok(created)
    }

    fn from_parts(
        id: PoolId,
        dir: &Path,
        purpose: Purpose,
        provenance: Provenance,
        pool: File,
        cursor: File,
    ) -> Self {
        Self {
            id,
            dir: dir.to_path_buf(),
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
            crash: std::sync::atomic::AtomicU8::new(0),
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
        if OLD_MAGICS.iter().any(|m| head[..8] == m[..]) {
            return Err(EntropyError::OldFormat);
        }
        let witnessed = &head[..8] == MAGIC_WITNESSED;
        if !(witnessed || &head[..8] == MAGIC)
            || head[10..HEADER_USED] != id.0
            || head[HEADER_USED..].iter().any(|&b| b != 0)
        {
            return Err(EntropyError::Corrupt("bad magic or pool id"));
        }
        match witnessing {
            #[cfg(any(test, feature = "unprotected-pools"))]
            Witnessing::Unwitnessed if witnessed => return Err(EntropyError::WitnessRequired),
            Witnessing::Witnessed { .. } if !witnessed => return Err(EntropyError::NotWitnessed),
            _ => {}
        }
        let provenance = Provenance::from_u8(head[8])
            .filter(|p| p.is_secret())
            .ok_or(EntropyError::Corrupt("bad provenance"))?;
        let purpose = Purpose::from_u8(head[9]).ok_or(EntropyError::Corrupt("bad purpose"))?;
        let opened = Self::from_parts(id, &dir.canonicalize()?, purpose, provenance, pool, cursor);
        {
            let mut g = opened.lock()?;
            let r = opened.load(&mut g);
            let _ = g.cursor.unlock();
            r?;
        }
        if let Some((witness, lease)) = witnessing.guard() {
            opened.attach(witness, lease)?;
        }
        Ok(opened)
    }

    /// Claim the witness record and burn forward to its floor.
    fn attach(&self, witness: &dyn Witness, lease: u64) -> Result<(), EntropyError> {
        let claim = witness.claim(self.id)?;
        let mark = claim.mark();
        // A pool only ever records marks on its boundaries; another one would cut a word or slot.
        if !mark.base.is_multiple_of(self.unit()) || !mark.floor.is_multiple_of(self.unit()) {
            return Err(EntropyError::Corrupt(
                "witness mark off a word or slot boundary",
            ));
        }
        let mut g = self.lock()?;
        let r = (|| {
            let rec = self.load(&mut g)?;
            let cur = rec.cursor;
            if cur > mark.floor {
                return Err(EntropyError::WitnessBehind);
            }
            // The floor is capped at the committed length when it is written, and that length
            // moves only forward, at a commit; so a floor beyond it also shows an older copy.
            let rolled_back = cur < mark.base || mark.floor > rec.committed;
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
        let rec = self.state(pool, cursor)?;
        let cur = rec.cursor;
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
        // Never past the committed end. A record rolled back under this handle can put that end
        // below what the handle has seen; `must_reach` then holds the floor, and the rest is burned
        // once the material is there again.
        let target = guard.seen.max(guard.must_reach).min(rec.committed);
        if cur < target {
            write_record(cursor, self.id, rec.next(target, rec.committed)?)?;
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
            let cap = self.load(&mut g)?.committed;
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
            if target > self.load(&mut g)?.committed {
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
        let rec = self.load(g)?;
        let (cur, cap) = (rec.cursor, rec.committed);
        if cur >= target {
            return Ok(());
        }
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
        write_record(&mut g.cursor, self.id, rec.next(target, cap)?)?;
        if let Some(guard) = &mut g.guard {
            guard.seen = target;
        }
        erase(&mut g.pool, cur, target)
    }

    /// [`next_floor`], kept on a slot or word boundary.
    fn floor_for(&self, end: u64, lease: u64, cap: u64) -> u64 {
        next_floor(end, lease, cap)
            .next_multiple_of(self.unit())
            .min(cap)
    }

    /// The unit this pool is used in.
    fn unit(&self) -> u64 {
        unit_of(self.purpose)
    }

    /// The cursor record, refused if it does not fit the pool: a slotted pool's cursor or
    /// committed length off a boundary, or a pool file shorter than the committed material.
    fn state(&self, pool: &File, cursor: &mut File) -> Result<Record, EntropyError> {
        let r = read_record(cursor, self.id)?;
        let (on_cursor, on_committed) = if self.purpose == Purpose::SlottedAuthentication {
            (
                "cursor off a slot boundary",
                "committed length off a slot boundary",
            )
        } else {
            (
                "cursor off a word boundary",
                "committed length off a word boundary",
            )
        };
        if !r.cursor.is_multiple_of(self.unit()) {
            return Err(EntropyError::Corrupt(on_cursor));
        }
        if !r.committed.is_multiple_of(self.unit()) {
            return Err(EntropyError::Corrupt(on_committed));
        }
        let end = HEADER_LEN
            .checked_add(r.committed)
            .ok_or(EntropyError::Corrupt("committed length out of range"))?;
        if file_len(pool)? < end {
            return Err(EntropyError::Corrupt(
                "pool file shorter than its committed material",
            ));
        }
        Ok(r)
    }

    /// [`Pool::state`] of the locked files.
    fn load(&self, g: &mut Files) -> Result<Record, EntropyError> {
        self.state(&g.pool, &mut g.cursor)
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
            let rec = self.load(&mut g)?;
            Ok(Stats {
                capacity: rec.committed,
                consumed: rec.cursor,
                remaining: rec.committed.saturating_sub(rec.cursor),
            })
        })();
        let _ = g.cursor.unlock();
        r
    }

    /// Claim this pool for as long as the returned [`Claim`] lives: an exclusive lock on the claim
    /// file made with the pool. It stops a second claim, from this process or another, and is
    /// released when the `Claim` is dropped or the process ends. It does not stop operations
    /// through other handles: a claim is for the one user of a pool, such as a transport endpoint,
    /// to say so (`docs/trust-fabric/design-lanes.md`). The claim file is never made again here, so
    /// one removed under a live holder makes later claims fail instead of succeeding beside it.
    ///
    /// # Errors
    /// [`EntropyError::Claimed`] if another holder has the claim; [`EntropyError::ClaimMissing`] if
    /// the claim file is gone; [`EntropyError::Permissions`] if others can read it;
    /// [`EntropyError::Corrupt`] if it is not a regular file; I/O errors.
    pub fn claim(&self) -> Result<Claim, EntropyError> {
        let path = claim_path(&self.dir, self.id);
        let seen = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(EntropyError::ClaimMissing);
            }
            Err(e) => return Err(e.into()),
        };
        if !seen.file_type().is_file() {
            return Err(EntropyError::Corrupt(
                "the claim file is not a regular file",
            ));
        }
        // Read-only: locking needs no more, and a directory that cannot be written still works.
        let file = File::open(&path)?;
        check_private(&file)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = file.metadata()?;
            if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
                return Err(EntropyError::Corrupt(
                    "the claim file changed while it was opened",
                ));
            }
        }
        file.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => EntropyError::Claimed,
            TryLockError::Error(e) => e.into(),
        })?;
        Ok(Claim { _file: file })
    }

    /// The accounting that pool `id` in `dir` has recorded, read without opening the pool: no lock
    /// is taken, no witness is consulted and no material is read, so it works while another handle
    /// holds the pool. For monitoring and tests. After a rollback of a witnessed pool's files the
    /// pool stands further on than this record says until it is opened and settles.
    ///
    /// # Errors
    /// Corrupt state or an I/O error.
    pub fn recorded_stats(dir: &Path, id: PoolId) -> Result<Stats, EntropyError> {
        let (_, cursor) = paths(dir, id);
        let rec = read_record(&mut File::open(cursor)?, id)?;
        Ok(Stats {
            capacity: rec.committed,
            consumed: rec.cursor,
            remaining: rec.committed - rec.cursor,
        })
    }

    /// True when fewer than `low_water` bytes remain: time to replenish.
    ///
    /// # Errors
    /// As [`Pool::stats`].
    pub fn needs_replenishment(&self, low_water: u64) -> Result<bool, EntropyError> {
        Ok(self.stats()?.remaining < low_water)
    }

    /// Take `len` unused bytes, exactly once: whole words, so `len` is a multiple of
    /// [`WORD_LEN`].
    ///
    /// The cursor is advanced and synced before the bytes are read. If any word of the requested
    /// region is erased (an old cursor was restored), fails with [`EntropyError::Burned`]; the
    /// cursor stays advanced, so the region is never offered again.
    ///
    /// # Errors
    /// [`EntropyError::InvalidLength`], [`EntropyError::Exhausted`] (cursor unchanged),
    /// [`EntropyError::Burned`], corrupt state or an I/O error.
    pub fn reserve(&self, len: usize) -> Result<Reservation, EntropyError> {
        if self.purpose == Purpose::SlottedAuthentication {
            return Err(EntropyError::SlottedPool);
        }
        if !(MIN_RESERVATION..=MAX_RESERVATION).contains(&len) || !len.is_multiple_of(WORD_LEN) {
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
        let rec = self.load(g)?;
        let (cur, cap) = (rec.cursor, rec.committed);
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
        write_record(&mut g.cursor, self.id, rec.next(end, cap)?)?;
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
        if holds_erased_word(&bytes) {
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
    /// [`EntropyError::Burned`] if any word of the region is erased (all zero). `offset` and
    /// `len` are whole words.
    ///
    /// # Errors
    /// As above, plus [`EntropyError::InvalidLength`], [`EntropyError::OffBoundary`] and I/O
    /// errors.
    pub fn peek_unspent(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, EntropyError> {
        if self.purpose == Purpose::SlottedAuthentication {
            return Err(EntropyError::SlottedPool);
        }
        if !(MIN_RESERVATION..=MAX_RESERVATION).contains(&len) || !len.is_multiple_of(WORD_LEN) {
            return Err(EntropyError::InvalidLength);
        }
        if !offset.is_multiple_of(WORD) {
            return Err(EntropyError::OffBoundary(offset));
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
            let rec = self.load(&mut g)?;
            let (cursor, cap) = (rec.cursor, rec.committed);
            if offset < cursor {
                return Err(EntropyError::AlreadySpent { offset, cursor });
            }
            offset
                .checked_add(len as u64)
                .filter(|&end| end <= cap)
                .ok_or(EntropyError::OutOfRange)?;
            let mut bytes = Zeroizing::new(vec![0u8; len]);
            g.pool.seek(SeekFrom::Start(HEADER_LEN + offset))?;
            g.pool.read_exact(&mut bytes)?;
            if holds_erased_word(&bytes) {
                return Err(EntropyError::Burned);
            }
            Ok(bytes)
        })();
        let _ = g.cursor.unlock();
        r
    }

    /// Append a batch of freshly provisioned material that starts at offset `at` of the pool.
    ///
    /// `at` belongs to the batch: both peers append the same batch at the same `at`, and a caller
    /// that repeats the call after an error or a crash passes the `at` it had before the first
    /// attempt, never a capacity read since. The batch is committed whole or not at all: it is
    /// synced first, and only then is the committed length in the cursor record moved past it. A
    /// batch that is already in the pool is recognised by what is left unspent of it, and nothing
    /// is added ([`Replenished::AlreadyPresent`]).
    ///
    /// Bytes that an interrupted attempt left past the committed end of the pool file are kept
    /// only if they are the start of this batch: a replenishment never overwrites anything already
    /// in the pool file. Other bytes there are refused until [`Pool::discard_uncommitted`] removes
    /// them. See `docs/trust-fabric/design-replenish.md`.
    ///
    /// # Errors
    /// [`EntropyError::InvalidLength`] for an empty batch, an end beyond the largest offset, or
    /// a batch or `at` not in whole slots (slotted pool) or words. [`EntropyError::CapacityMismatch`] if the
    /// committed material does not end at `at` and the batch is not already in the pool,
    /// [`EntropyError::NotThisBatch`] if other material lies where the batch would, and
    /// [`EntropyError::UncommittedTail`]: in these cases nothing is written. Corrupt state, a
    /// witness failure or an I/O error: the call may be repeated with the same arguments.
    pub fn replenish(&self, at: u64, batch: &[u8]) -> Result<Replenished, EntropyError> {
        let unit = self.unit();
        let whole = (batch.len() as u64).is_multiple_of(unit) && at.is_multiple_of(unit);
        let end = at
            .checked_add(batch.len() as u64)
            .filter(|e| !batch.is_empty() && whole && e.checked_add(HEADER_LEN).is_some())
            .ok_or(EntropyError::InvalidLength)?;
        let mut g = self.lock()?;
        let r = self.replenish_locked(&mut g, at, end, batch);
        let _ = g.cursor.unlock();
        r
    }

    fn replenish_locked(
        &self,
        g: &mut Files,
        at: u64,
        end: u64,
        batch: &[u8],
    ) -> Result<Replenished, EntropyError> {
        self.settle(g)?;
        let rec = self.load(g)?;
        // Already in the pool: recognised by what is left unspent of it. Once all of it is
        // spent, the offset is the only evidence left.
        if end <= rec.committed {
            let from = rec.cursor.clamp(at, end);
            let unspent = &batch[usize::try_from(from - at).unwrap_or(batch.len())..];
            if !unspent.is_empty() && !holds(&mut g.pool, from, unspent)? {
                return Err(EntropyError::NotThisBatch);
            }
            // Written again so that a commit whose sync reported an error is on disk before it
            // is reported as present.
            write_record(&mut g.cursor, self.id, rec.next(rec.cursor, rec.committed)?)?;
            return Ok(Replenished::AlreadyPresent);
        }
        if at != rec.committed {
            return Err(EntropyError::CapacityMismatch {
                at,
                committed: rec.committed,
            });
        }
        // Bytes past the committed end stay only if they are the start of this batch: anything
        // else may be erased material behind a rolled-back record, and is never overwritten.
        let before = file_len(&g.pool)?;
        let tail = before - (HEADER_LEN + rec.committed);
        let tail_len = usize::try_from(tail).unwrap_or(usize::MAX);
        if tail_len > batch.len() || (tail > 0 && !holds(&mut g.pool, at, &batch[..tail_len])?) {
            return Err(EntropyError::UncommittedTail { len: tail });
        }
        // The record that will commit the batch, made before anything is written.
        let next = rec.next(rec.cursor, end)?;
        // 1. The rest of the batch, synced. An error reported here takes back what this call
        //    wrote, and only that.
        let rest = &batch[tail_len..];
        #[cfg(test)]
        if self.crashes(Crash::InBatch) {
            g.pool.seek(SeekFrom::End(0))?;
            g.pool.write_all(&rest[..rest.len() / 2])?;
            return Err(EntropyError::Injected); // a dead process cleans nothing up
        }
        if let Err(e) = self.append(&mut g.pool, rest) {
            let _ = g.pool.set_len(before);
            let _ = g.pool.sync_all();
            return Err(e);
        }
        #[cfg(test)]
        if self.crashes(Crash::AfterBatch) {
            return Err(EntropyError::Injected);
        }
        // 2. The commit point. Nothing is cut back from here on: the record may have landed even
        //    if its write reports an error, and a pool file shorter than its record is refused.
        #[cfg(test)]
        if self.crashes(Crash::InRecord) {
            g.cursor
                .seek(SeekFrom::Start((next.seq % 2) * SLOT_LEN as u64))?;
            g.cursor
                .write_all(&encode_record(self.id, next)[..SLOT_LEN / 2])?;
            return Err(EntropyError::Injected);
        }
        write_record(&mut g.cursor, self.id, next)?;
        #[cfg(test)]
        if self.crashes(Crash::ErrorAfterRecord) || self.crashes(Crash::AfterRecord) {
            return Err(EntropyError::Injected);
        }
        // 3. A witnessed pool burns at once up to a floor that the new material now reaches.
        self.settle(g)?;
        Ok(Replenished::Appended)
    }

    fn append(&self, pool: &mut File, bytes: &[u8]) -> Result<(), EntropyError> {
        pool.seek(SeekFrom::End(0))?;
        #[cfg(test)]
        if self.crashes(Crash::ErrorInBatch) {
            pool.write_all(&bytes[..bytes.len() / 2])?;
            return Err(EntropyError::Injected);
        }
        pool.write_all(bytes)?;
        pool.sync_all()?;
        Ok(())
    }

    /// Bytes past the committed end of the pool file, left there by an interrupted
    /// replenishment. They are never counted or issued.
    ///
    /// # Errors
    /// Corrupt state or an I/O error.
    pub fn uncommitted_len(&self) -> Result<u64, EntropyError> {
        let mut g = self.lock()?;
        let r = self
            .load(&mut g)
            .and_then(|rec| Ok(file_len(&g.pool)? - (HEADER_LEN + rec.committed)));
        let _ = g.cursor.unlock();
        r
    }

    /// Remove the bytes past the committed end of the pool file (see
    /// [`Pool::uncommitted_len`]), overwriting them with `0xff` first: never with zeros, so that a
    /// discard cut short by a crash does not leave a tail that looks erased. Returns how many were
    /// removed.
    ///
    /// An unwitnessed pool refuses ([`EntropyError::TailMayBeErased`]) when the tail, together
    /// with the [`MIN_RESERVATION`]` - 1` bytes before it, contains [`MIN_RESERVATION`] zero bytes
    /// in a row. That is what spent material looks like behind a cursor record that was rolled
    /// back: everything below a cursor is erased, and a reservation that crossed the older end
    /// erased bytes on both sides of it. Appending its batch again would bring the spent bytes
    /// back. Nothing local tells such a tail from zeros a file system left after a crash, so
    /// removing it is left to an operator, outside this crate. A witnessed pool removes it: its
    /// floor burns whatever was issued, as far as the witness is independent of what was rolled
    /// back.
    ///
    /// # Errors
    /// [`EntropyError::TailMayBeErased`], corrupt state, a witness failure or an I/O error.
    pub fn discard_uncommitted(&self) -> Result<u64, EntropyError> {
        let mut g = self.lock()?;
        let r = (|| {
            self.settle(&mut g)?;
            let rec = self.load(&mut g)?;
            let end = HEADER_LEN + rec.committed;
            let tail = file_len(&g.pool)? - end;
            if tail == 0 {
                return Ok(0);
            }
            let from = rec.committed.saturating_sub(MIN_RESERVATION as u64 - 1);
            let reach = rec.committed - from + tail;
            if g.guard.is_none() && has_zero_run(&mut g.pool, from, reach)? {
                return Err(EntropyError::TailMayBeErased);
            }
            fill(&mut g.pool, rec.committed, rec.committed + tail, 0xff)?;
            #[cfg(test)]
            if self.crashes(Crash::AfterDiscardFill) {
                return Err(EntropyError::Injected);
            }
            g.pool.set_len(end)?;
            g.pool.sync_all()?;
            Ok(tail)
        })();
        let _ = g.cursor.unlock();
        r
    }
}

#[cfg(test)]
impl Pool {
    /// Stop the next replenishment that reaches `at` there.
    pub(crate) fn crash_next(&self, at: Crash) {
        self.crash
            .store(at as u8, std::sync::atomic::Ordering::SeqCst);
    }

    /// Cancel a stop that was not reached.
    pub(crate) fn crash_clear(&self) {
        self.crash.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    fn crashes(&self, at: Crash) -> bool {
        self.crash
            .compare_exchange(
                at as u8,
                0,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
    }
}

#[cfg(test)]
mod claim_tests;
#[cfg(test)]
mod replenish_tests;
#[cfg(test)]
mod slot_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod witness_tests;
#[cfg(test)]
mod word_tests;
