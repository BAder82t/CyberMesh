//! Handshake and record protocol. See the crate docs for the guarantees and their limits.
//!
//! # Streams
//!
//! Each direction has two pools: encryption (pad) and authentication. Each party holds a copy
//! of all four; the sender consumes its direction's pools and the receiver consumes its copy of
//! the same pools, in the same order, so both stay in lockstep. The authentication stream of a
//! direction is used in 32-byte slots, a key half then a pad half (pool purpose
//! `SlottedAuthentication`): one slot for the hello (the session hash key and the hello's pad),
//! (initiator only) one for the finished message, then one per record, of which only the pad half
//! is used. A byte therefore has one role for both parties. The encryption stream is one pad per
//! record, as long as the record's frame.
//!
//! # Messages
//!
//! ```text
//! Hello    'H' ver profile role  session_id[16]  auth_start[8]  enc_start[8]  tag[16]
//! Finished 'F' ver session_id[16]  tag[16]
//! Record   ver session_id[16] dir seq[8] ctlen[4]  ciphertext  tag[16]
//! Frame    type[1] len[4] data  zero-padding    (a multiple of 8 bytes, at least 8), encrypted as a whole
//! ```
//!
//! Handshake (initiator I, responder R): `I -> R: Hello`, `R -> I: Hello`, `I -> R: Finished`.
//! R's hello is tagged over R's header and I's complete hello, and I's finished is tagged over
//! both complete hellos, so each side proves it saw the other's hello unchanged (transcript
//! binding without a hash). `auth_start` and `enc_start` are the sender's pool cursors. The
//! receiver refuses cursors behind its own copies (`OutOfStep`); cursors ahead of them it follows,
//! after the hello has verified and within the endpoint's [`CatchUp`] bounds, by burning its copies
//! forward (`docs/trust-fabric/design-catch-up.md`).

use cybermesh_entropy::{
    AUTH_SLOT_LEN, Claim, EntropyError, MAX_RESERVATION, MIN_RESERVATION, Pool, PoolId, Purpose,
    Replenished, Reservation, WORD_LEN,
};
use cybermesh_trust::mac::{
    MacError, MacKey, ONE_TIME_MATERIAL_LEN, TAG_LEN, Tag, Verifier, verify_one_time,
};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zeroize::{Zeroize, Zeroizing};

use crate::SecurityProfile;

/// Largest data payload of one record.
pub const MAX_RECORD_DATA: usize = 1 << 16;
const MIN_FRAME: usize = 8;
/// A frame is whole words of encryption pad: the pool is spent in words
/// (`docs/trust-fabric/design-erased-words.md`).
const MAX_FRAME: usize = (MAX_RECORD_DATA + 5).next_multiple_of(WORD_LEN);
const VERSION: u8 = 3;
// A slot is exactly a key half and a pad half, and the material of a one-time tag.
const _: () = assert!(AUTH_SLOT_LEN == 2 * TAG_LEN && AUTH_SLOT_LEN == ONE_TIME_MATERIAL_LEN);
const HELLO_BODY: usize = 1 + 1 + 1 + 1 + 16 + 8 + 8;
const HELLO_LEN: usize = HELLO_BODY + TAG_LEN;
const FINISHED_BODY: usize = 1 + 1 + 16;
const FINISHED_LEN: usize = FINISHED_BODY + TAG_LEN;
const REC_HEADER: usize = 1 + 16 + 1 + 8 + 4;
const DOM_HELLO: &[u8] = b"cybermesh-transport v2 hello";
const DOM_FINISHED: &[u8] = b"cybermesh-transport v2 finished";
const DOM_RECORD: &[u8] = b"cybermesh-transport v2 record";
const TYPE_DATA: u8 = 0;
const TYPE_CLOSE: u8 = 1;

/// Failures. None carries secret material.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("profile {0:?} is not supported: only the information-theoretic profile exists")]
    ProfileUnsupported(SecurityProfile),
    #[error("peer announced profile {0:?}: refusing to downgrade")]
    Downgrade(u8),
    #[error("pools are unsuitable: {0}")]
    BadEndpoint(&'static str),
    #[error("malformed message")]
    Malformed,
    #[error("authentication failed; session ended")]
    Authentication,
    #[error("pools are out of step ({what}: ours {ours}, theirs {theirs})")]
    OutOfStep {
        what: &'static str,
        ours: u64,
        theirs: u64,
    },
    #[error("record out of order or repeated (expected {expected}, got {got}); session ended")]
    Order { expected: u64, got: u64 },
    #[error("record belongs to another session or direction; session ended")]
    WrongSession,
    #[error("secret pool exhausted: replenish both parties' pools to continue")]
    KeyExhausted,
    #[error("payload larger than {MAX_RECORD_DATA} bytes")]
    TooLarge,
    #[error("session is closed")]
    Closed,
    #[error("session was terminated by an earlier failure")]
    Terminated,
    #[error("entropy: {0}")]
    Entropy(#[from] EntropyError),
    #[error("mac: {0}")]
    Mac(#[from] MacError),
    #[error("randomness source failed")]
    Randomness,
    #[error("malformed resync message")]
    BadSync,
    #[error(
        "this endpoint has not applied a fresh sync response since it was opened or since a \
         handshake on it failed: ask the peer first (sync_request, then resync) before starting or \
         accepting a handshake"
    )]
    NotSynced,
    #[error("the sync response does not answer the request it was given; nothing was changed")]
    SyncNotRequested,
    #[error("the sync message does not authenticate; nothing was changed")]
    SyncAuthentication,
    #[error(
        "the sync message names material this side has already spent: a replay, or the peer is behind"
    )]
    SyncStale,
    #[error("peer's cursor for the {pool} pool is beyond what was provisioned")]
    ResyncExceedsPool { pool: &'static str },
    #[error("resync would burn {gap} bytes of the {pool} pool, over the allowed {max}")]
    ResyncExceedsPolicy {
        pool: &'static str,
        gap: u64,
        max: u64,
    },
    #[error(
        "cursors of the {pool} pool differ by {gap} bytes, which no sequence of records can cause"
    )]
    Misaligned { pool: &'static str, gap: u64 },
    #[error(
        "the peer is {gap} bytes ahead in the {pool} pool, more than the {max} a hello may be followed"
    )]
    CatchUpExceedsPolicy {
        pool: &'static str,
        gap: u64,
        max: u64,
    },
    #[error(
        "following the peer would burn {gap} bytes, more than the {left} left of the catch-up budget: resync"
    )]
    CatchUpBudget { gap: u64, left: u64 },
    #[error("the {pool} pool is claimed by another holder, such as another endpoint")]
    PoolInUse { pool: &'static str },
    #[error(
        "the {pool} pool has no restore witness: a restore of it could not be detected, so it \
         cannot be used (docs/trust-fabric/design-restore-witness.md)"
    )]
    Unwitnessed { pool: &'static str },
}

/// The names of an endpoint's four pools, in the order of [`Endpoint::pool_ids`].
const POOL_NAMES: [&str; 4] = [
    "send encryption",
    "send authentication",
    "receive encryption",
    "receive authentication",
];

/// One of an endpoint's four pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolRole {
    /// The pad of the records this side sends.
    SendEncryption,
    /// The authentication slots of the hellos, finished message, sync responses and records this
    /// side sends.
    SendAuthentication,
    /// This side's copy of the peer's send encryption pool.
    ReceiveEncryption,
    /// This side's copy of the peer's send authentication pool.
    ReceiveAuthentication,
}

/// How far a receiver follows a peer whose hello is ahead of it
/// (`docs/trust-fabric/design-catch-up.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatchUp {
    /// Largest gap followed in one receive pool by one hello, in bytes.
    pub max_step: u64,
    /// Bytes catch-up may burn in the two receive pools together since the last sync response
    /// this endpoint applied. Kept in memory only.
    pub budget: u64,
}

impl CatchUp {
    /// Follow nothing: a hello that is ahead is refused.
    pub const NONE: CatchUp = CatchUp {
        max_step: 0,
        budget: 0,
    };

    /// Whether these bounds let any hello be followed.
    fn follows(self) -> bool {
        self.max_step > 0 && self.budget > 0
    }
}

/// Which side of the handshake a party is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    Initiator = 0,
    Responder = 1,
}

/// One party's four pools. Both parties hold identical copies of the same four pools; the
/// initiator sends on `ir` and the responder on `ri`.
pub struct Endpoint {
    role: Role,
    send_enc: Pool,
    send_auth: Pool,
    recv_enc: Pool,
    recv_auth: Pool,
    /// True once a fresh sync response has been applied since this endpoint was opened. Opening
    /// an endpoint (a restart, a restore) always starts it false: nothing durable carries it.
    synced: AtomicBool,
    /// How many restores the pools had counted when the last fresh response was applied.
    restores_at_sync: AtomicU64,
    catch_up: CatchUp,
    /// Bytes burned by catch-up since the last fresh response was applied.
    caught_up: AtomicU64,
    /// The claims on the four pools, held as long as the endpoint lives.
    _claims: Vec<Claim>,
}

impl core::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Endpoint")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// Check and take the four pools: encryption pools must have purpose `Encryption`,
    /// authentication pools `SlottedAuthentication`, all must be shared-secret provenance (local
    /// randomness is refused), all four must be distinct, and **all four must be witnessed**, the
    /// receive pools with a lease of 1. `catch_up` bounds how far this side follows a peer whose
    /// hello is ahead of it; [`CatchUp::NONE`] follows nothing.
    ///
    /// An unwitnessed pool is refused because nothing local can tell it was restored from an older
    /// copy: a restored unwitnessed pool hands out pad and authentication material it has already
    /// used, and no exchange with the peer can tell for a message that was lost or in flight
    /// (`docs/trust-fabric/known-issues.md`, #1). A witness only protects against what does not
    /// roll it back too (`docs/trust-fabric/design-restore-witness.md`, section 4), and this check
    /// trusts whatever `Witness` the pool was opened with: `FileWitness` is the only implementation
    /// provided. A pool refuses a witness that says it lies in the pool's directory or on its file
    /// system; one that keeps its records where the pool is restored and says otherwise voids it.
    ///
    /// # Errors
    /// [`TransportError::BadEndpoint`]; [`TransportError::Unwitnessed`]; [`TransportError::PoolInUse`]
    /// if another holder has claimed one of the pools (`docs/trust-fabric/design-lanes.md`); entropy
    /// errors from claiming them, such as a missing or unsafe claim file.
    pub fn new(
        profile: SecurityProfile,
        role: Role,
        send_enc: Pool,
        send_auth: Pool,
        recv_enc: Pool,
        recv_auth: Pool,
        catch_up: CatchUp,
    ) -> Result<Self, TransportError> {
        Self::build(
            profile,
            role,
            [send_enc, send_auth, recv_enc, recv_auth],
            catch_up,
            true,
        )
    }

    /// As [`Endpoint::new`], but accepting unwitnessed pools. Test code only: it keeps the tests of
    /// the protocol logic and the demonstrations of the restore attacks on unwitnessed pools
    /// (`resync/tests.rs`) running. Following a peer still needs every pool witnessed.
    #[cfg(test)]
    pub(crate) fn new_unwitnessed(
        profile: SecurityProfile,
        role: Role,
        send_enc: Pool,
        send_auth: Pool,
        recv_enc: Pool,
        recv_auth: Pool,
        catch_up: CatchUp,
    ) -> Result<Self, TransportError> {
        Self::build(
            profile,
            role,
            [send_enc, send_auth, recv_enc, recv_auth],
            catch_up,
            false,
        )
    }

    fn build(
        profile: SecurityProfile,
        role: Role,
        [send_enc, send_auth, recv_enc, recv_auth]: [Pool; 4],
        catch_up: CatchUp,
        require_witness: bool,
    ) -> Result<Self, TransportError> {
        if profile != SecurityProfile::InformationTheoretic {
            return Err(TransportError::ProfileUnsupported(profile));
        }
        for p in [&send_enc, &recv_enc] {
            if p.purpose() != Purpose::Encryption {
                return Err(TransportError::BadEndpoint(
                    "encryption pool has the wrong purpose",
                ));
            }
        }
        for p in [&send_auth, &recv_auth] {
            if p.purpose() != Purpose::SlottedAuthentication {
                return Err(TransportError::BadEndpoint(
                    "authentication pool has the wrong purpose",
                ));
            }
        }
        let all = [&send_enc, &send_auth, &recv_enc, &recv_auth];
        if all.iter().any(|p| !p.provenance().is_shared_secret()) {
            return Err(TransportError::BadEndpoint(
                "pools must be shared-secret material, not local randomness",
            ));
        }
        for (i, a) in all.iter().enumerate() {
            if all[i + 1..].iter().any(|b| b.id() == a.id()) {
                return Err(TransportError::BadEndpoint(
                    "the four pools must be distinct",
                ));
            }
        }
        // A lease would let a restarted party's receive cursor pass the peer's send cursor, and
        // it would then refuse the peer's sync response as stale.
        if [&recv_enc, &recv_auth]
            .iter()
            .any(|p| p.witness_lease().is_some_and(|l| l != 1))
        {
            return Err(TransportError::BadEndpoint(
                "receive pools must use a witness lease of 1",
            ));
        }
        // Fail closed: without a witness, a restore of the pool cannot be detected and its
        // material may be used a second time.
        if require_witness
            && let Some((pool, _)) = POOL_NAMES
                .into_iter()
                .zip(all)
                .find(|(_, p)| p.witness_lease().is_none())
        {
            return Err(TransportError::Unwitnessed { pool });
        }
        if catch_up.follows() && all.iter().any(|p| p.witness_lease().is_none()) {
            return Err(TransportError::BadEndpoint(
                "following a peer that is ahead needs every pool witnessed",
            ));
        }
        // One endpoint per pool: a second one fails here, before anything is read or spent
        // (`docs/trust-fabric/design-lanes.md`).
        let mut claims = Vec::with_capacity(all.len());
        for (pool, p) in POOL_NAMES.into_iter().zip(all) {
            claims.push(p.claim().map_err(|e| match e {
                EntropyError::Claimed => TransportError::PoolInUse { pool },
                other => other.into(),
            })?);
        }
        Ok(Self {
            role,
            send_enc,
            send_auth,
            recv_enc,
            recv_auth,
            synced: AtomicBool::new(false),
            restores_at_sync: AtomicU64::new(0),
            catch_up,
            caught_up: AtomicU64::new(0),
            _claims: claims,
        })
    }

    /// Whether a fresh sync response has been applied since this endpoint was opened. A handshake
    /// can be started or accepted only when this is true (see [`Endpoint::resync`]).
    #[must_use]
    pub fn is_synced(&self) -> bool {
        self.synced.load(Ordering::Acquire)
    }

    /// A fresh sync response was applied: the gate opens and the catch-up budget is whole again.
    pub(crate) fn mark_synced(&self) {
        self.restores_at_sync
            .store(self.restores_counted(), Ordering::Release);
        self.caught_up.store(0, Ordering::Release);
        self.synced.store(true, Ordering::Release);
    }

    fn restores_counted(&self) -> u64 {
        self.pools()
            .iter()
            .map(|(_, p)| p.restores_detected())
            .sum()
    }

    /// Whether any witnessed pool has shown evidence of having been restored from an older copy,
    /// at opening or since. Unwitnessed pools cannot tell. The pools have already burned what
    /// may not be reused; the operator should find out why it happened.
    ///
    /// # Errors
    /// Entropy errors: a pool or its witness that cannot be read.
    pub fn restore_detected(&self) -> Result<bool, TransportError> {
        for (_, p) in self.pools() {
            p.stats()?;
        }
        Ok(self.restores_counted() > 0)
    }

    /// The endpoint a handshake that was given up hands back. Unwitnessed pools cannot tell a
    /// rollback under a live endpoint, so such an endpoint goes back through the start-up rule, as
    /// a reopened one would; a witnessed one keeps its state, and a rollback still closes the gate.
    fn given_back(self) -> Self {
        if self
            .pools()
            .iter()
            .any(|(_, p)| p.witness_lease().is_none())
        {
            self.synced.store(false, Ordering::Release);
        }
        self
    }

    fn require_synced(&self) -> Result<(), TransportError> {
        // Look at the pools first: a rollback underneath a live endpoint closes the gate again.
        self.restore_detected()?;
        if self.restores_counted() != self.restores_at_sync.load(Ordering::Acquire) {
            self.synced.store(false, Ordering::Release);
        }
        if self.is_synced() {
            Ok(())
        } else {
            Err(TransportError::NotSynced)
        }
    }

    fn dir(&self) -> u8 {
        self.role as u8
    }

    pub(crate) fn role(&self) -> Role {
        self.role
    }

    /// The ids of the four pools, in the order send encryption, send authentication, receive
    /// encryption, receive authentication: which lane this endpoint holds
    /// (`docs/trust-fabric/design-lanes.md`).
    #[must_use]
    pub fn pool_ids(&self) -> [PoolId; 4] {
        self.pools().map(|(_, p)| p.id())
    }

    /// Append a batch to one of this endpoint's pools, as [`Pool::replenish`] does, through the
    /// handle the endpoint holds (`docs/trust-fabric/design-replenish.md`).
    ///
    /// # Errors
    /// The errors of [`Pool::replenish`], unchanged.
    pub fn replenish(
        &self,
        pool: PoolRole,
        at: u64,
        batch: &[u8],
    ) -> Result<Replenished, TransportError> {
        let p = match pool {
            PoolRole::SendEncryption => &self.send_enc,
            PoolRole::SendAuthentication => &self.send_auth,
            PoolRole::ReceiveEncryption => &self.recv_enc,
            PoolRole::ReceiveAuthentication => &self.recv_auth,
        };
        Ok(p.replenish(at, batch)?)
    }

    pub(crate) fn pools(&self) -> [(&'static str, &Pool); 4] {
        let [se, sa, re, ra] = POOL_NAMES;
        [
            (se, &self.send_enc),
            (sa, &self.send_auth),
            (re, &self.recv_enc),
            (ra, &self.recv_auth),
        ]
    }
}

fn consumed(p: &Pool) -> Result<u64, TransportError> {
    Ok(p.stats()?.consumed)
}

fn tagged(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = domain.to_vec();
    for p in parts {
        m.extend_from_slice(p);
    }
    m
}

fn hello_body(role: Role, sid: &[u8; 16], auth_start: u64, enc_start: u64) -> [u8; HELLO_BODY] {
    let mut b = [0u8; HELLO_BODY];
    b[..4].copy_from_slice(&[
        b'H',
        VERSION,
        SecurityProfile::InformationTheoretic as u8,
        role as u8,
    ]);
    b[4..20].copy_from_slice(sid);
    b[20..28].copy_from_slice(&auth_start.to_be_bytes());
    b[28..36].copy_from_slice(&enc_start.to_be_bytes());
    b
}

/// The fixed header of a record, signed with the frame that follows it.
fn rec_header(sid: &[u8; 16], dir: u8, seq: u64, frame_len: u32) -> [u8; REC_HEADER] {
    let mut h = [0u8; REC_HEADER];
    h[0] = VERSION;
    h[1..17].copy_from_slice(sid);
    h[17] = dir;
    h[18..26].copy_from_slice(&seq.to_be_bytes());
    h[26..30].copy_from_slice(&frame_len.to_be_bytes());
    h
}

struct RecHeader {
    version: u8,
    sid: [u8; 16],
    dir: u8,
    seq: u64,
    frame_len: u32,
}

/// The fields of a record header, unchecked: every byte string of the right length has one reading.
fn parse_rec_header(h: &[u8; REC_HEADER]) -> RecHeader {
    let mut sid = [0u8; 16];
    sid.copy_from_slice(&h[1..17]);
    RecHeader {
        version: h[0],
        sid,
        dir: h[17],
        seq: u64::from_be_bytes([h[18], h[19], h[20], h[21], h[22], h[23], h[24], h[25]]),
        frame_len: u32::from_be_bytes([h[26], h[27], h[28], h[29]]),
    }
}

/// The length of the frame that carries `data_len` bytes: type and length, the data, whole words.
fn frame_len_for(data_len: usize) -> usize {
    (1 + 4 + data_len).max(MIN_FRAME).next_multiple_of(WORD_LEN)
}

struct Hello {
    sid: [u8; 16],
    auth_start: u64,
    enc_start: u64,
    tag: Tag,
}

/// Strict parse. The profile is checked before anything else: a different one is a downgrade.
fn parse_hello(b: &[u8], want_role: Role) -> Result<Hello, TransportError> {
    if b.len() != HELLO_LEN || b[0] != b'H' || b[1] != VERSION {
        return Err(TransportError::Malformed);
    }
    if b[2] != SecurityProfile::InformationTheoretic as u8 {
        return Err(TransportError::Downgrade(b[2]));
    }
    if b[3] != want_role as u8 {
        return Err(TransportError::Malformed);
    }
    let mut sid = [0u8; 16];
    sid.copy_from_slice(&b[4..20]);
    let mut t = [0u8; TAG_LEN];
    t.copy_from_slice(&b[HELLO_BODY..]);
    Ok(Hello {
        sid,
        auth_start: u64::from_be_bytes(
            b[20..28]
                .try_into()
                .map_err(|_| TransportError::Malformed)?,
        ),
        enc_start: u64::from_be_bytes(
            b[28..36]
                .try_into()
                .map_err(|_| TransportError::Malformed)?,
        ),
        tag: Tag::from_bytes(t),
    })
}

/// Spend the next slot of an authentication pool on a hello: the session hash key and the
/// hello's pad. Returns the slot's offset too.
fn hello_slot(p: &Pool) -> Result<(u64, MacKey, Reservation), TransportError> {
    let slot = p.reserve_slot()?;
    let at = slot.offset();
    #[cfg(test)]
    spend_log::record(p.id(), at, AUTH_SLOT_LEN as u64);
    let (key, pad) = slot.into_halves();
    Ok((at, MacKey::from_reservation(key)?, pad))
}

/// Spend the next slot for a message under the session key. Only the pad half is used; the key
/// half is dropped unused, so that no byte a peer might read as a key was ever a pad.
fn pad_slot(p: &Pool) -> Result<Reservation, TransportError> {
    let slot = p.reserve_slot()?;
    #[cfg(test)]
    spend_log::record(p.id(), slot.offset(), AUTH_SLOT_LEN as u64);
    Ok(slot.into_halves().1)
}

/// The bytes spent must be the bytes that were checked.
fn spent_what_was_checked(spent: u64, checked: u64) -> Result<(), TransportError> {
    if spent == checked {
        Ok(())
    } else {
        Err(TransportError::Authentication)
    }
}

const AUTH_POOL: &str = "authentication pool";
const ENC_POOL: &str = "encryption pool";

/// Receive the peer's hello and follow it if it is ahead of this side
/// (`docs/trust-fabric/design-catch-up.md`, section 2). Nothing changes unless the hello verifies
/// against the slot it names and the gap is within the endpoint's bounds. Returns the session hash
/// key and the pad of the slot spent, as [`hello_slot`] does, and the bytes burned to get there,
/// `(encryption, authentication)`. The caller verifies again with the pad it was issued.
fn follow_hello(
    ep: &Endpoint,
    h: &Hello,
    msg: &[u8],
) -> Result<(MacKey, Reservation, (u64, u64)), TransportError> {
    let (a, e) = (h.auth_start, h.enc_start);
    // 1 to 3. Reads no material.
    let (ra, re) = check_offsets(ep, a, e)?;
    // 4. Verify against the slot the hello names, spending nothing.
    check_hello_at(ep, a, msg, &h.tag)?;
    // 5. The bounds, now that the hello is known to come from the peer.
    let (ga, ge) = (a - ra, e - re);
    charge_catch_up(ep, ga, ge)?;
    // 6. Burn forward. A crash from here on leaves the receive cursors between where they were
    //    and the hello's offsets, never past the peer.
    ep.recv_auth.burn_slots_to(a)?;
    #[cfg(test)]
    catch_up_crash::hit(catch_up_crash::Step::AuthBurned)?;
    burn_to(&ep.recv_enc, ENC_POOL, e)?;
    #[cfg(test)]
    catch_up_crash::hit(catch_up_crash::Step::Burned)?;
    // A second user of the pool may have moved it past the hello: records would then be read
    // with the wrong pad.
    let now = consumed(&ep.recv_enc)?;
    if now != e {
        return Err(TransportError::OutOfStep {
            what: ENC_POOL,
            ours: now,
            theirs: e,
        });
    }
    // 7. Spend the slot that was checked.
    let (spent, key, pad) = hello_slot(&ep.recv_auth)?;
    spent_what_was_checked(spent, a)?;
    #[cfg(test)]
    catch_up_crash::hit(catch_up_crash::Step::Spent)?;
    Ok((key, pad, (ge, ga)))
}

/// Steps 1 to 3 of following a hello naming offsets `(a, e)`: on the boundaries an honest sender
/// always uses, not behind this side, and within the material it holds. Reads no material. Returns
/// this side's cursors `(authentication, encryption)`.
fn check_offsets(ep: &Endpoint, a: u64, e: u64) -> Result<(u64, u64), TransportError> {
    // 1. An offset inside a slot would give a byte another role.
    if !offsets_aligned(a, e) {
        return Err(TransportError::Malformed);
    }
    let (auth, enc) = (ep.recv_auth.stats()?, ep.recv_enc.stats()?);
    match offsets_fault(
        a,
        e,
        (auth.consumed, enc.consumed),
        (auth.capacity, enc.capacity),
    ) {
        None => Ok((auth.consumed, enc.consumed)),
        Some(OffsetFault::Behind { what, ours, theirs }) => {
            Err(TransportError::OutOfStep { what, ours, theirs })
        }
        Some(OffsetFault::AuthExhausted) => Err(EntropyError::Exhausted {
            remaining: auth.remaining,
            requested: AUTH_SLOT_LEN,
        }
        .into()),
        Some(OffsetFault::AuthBeyondPool) => {
            Err(TransportError::ResyncExceedsPool { pool: AUTH_POOL })
        }
        Some(OffsetFault::EncBeyondPool) => {
            Err(TransportError::ResyncExceedsPool { pool: ENC_POOL })
        }
    }
}

/// Step 1 of [`check_offsets`], on plain numbers: the authentication offset is on a slot boundary
/// and the encryption offset on a word boundary.
fn offsets_aligned(a: u64, e: u64) -> bool {
    a.is_multiple_of(AUTH_SLOT_LEN as u64) && e.is_multiple_of(WORD_LEN as u64)
}

/// Why [`offsets_fault`] refuses a pair of offsets.
#[derive(Debug, PartialEq, Eq)]
enum OffsetFault {
    Behind {
        what: &'static str,
        ours: u64,
        theirs: u64,
    },
    AuthExhausted,
    AuthBeyondPool,
    EncBeyondPool,
}

/// Steps 2 and 3 of [`check_offsets`], on plain numbers. `ours` are this side's cursors and
/// `capacity` the pool sizes, each as (authentication, encryption); `(a, e)` are the peer's.
/// `None` means the offsets are not behind this side and within the material it holds.
fn offsets_fault(a: u64, e: u64, ours: (u64, u64), capacity: (u64, u64)) -> Option<OffsetFault> {
    let ((ra, re), (auth_capacity, enc_capacity)) = (ours, capacity);
    // 2. Behind: a replay, or a peer that was restored. That material is spent here already.
    for (what, ours, theirs) in [(AUTH_POOL, ra, a), (ENC_POOL, re, e)] {
        if theirs < ours {
            return Some(OffsetFault::Behind { what, ours, theirs });
        }
    }
    // 3. Beyond the material this side holds. In step with no slot left, it is plain exhaustion.
    if a.checked_add(AUTH_SLOT_LEN as u64)
        .is_none_or(|end| end > auth_capacity)
    {
        if a == ra {
            return Some(OffsetFault::AuthExhausted);
        }
        return Some(OffsetFault::AuthBeyondPool);
    }
    if e > enc_capacity {
        return Some(OffsetFault::EncBeyondPool);
    }
    None
}

/// Step 5: refuse a gap over `max_step` in either pool, then charge both gaps to the budget, or
/// refuse if they do not fit in what is left of it.
fn charge_catch_up(ep: &Endpoint, ga: u64, ge: u64) -> Result<(), TransportError> {
    let max = ep.catch_up.max_step;
    for (pool, gap) in [(AUTH_POOL, ga), (ENC_POOL, ge)] {
        if gap > max {
            return Err(TransportError::CatchUpExceedsPolicy { pool, gap, max });
        }
    }
    let gap = ga.saturating_add(ge);
    if gap == 0 {
        return Ok(());
    }
    let budget = ep.catch_up.budget;
    ep.caught_up
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |spent| {
            spent.checked_add(gap).filter(|&total| total <= budget)
        })
        .map(|_| ())
        .map_err(|spent| TransportError::CatchUpBudget {
            gap,
            left: budget.saturating_sub(spent),
        })
}

/// Move an unslotted pool's cursor forward to `target`, spending what lies between without using
/// it. A region already erased counts as burned. Does nothing if the cursor is there or past it.
pub(crate) fn burn_to(pool: &Pool, name: &'static str, target: u64) -> Result<(), TransportError> {
    let left = target.saturating_sub(consumed(pool)?);
    // A gap too small to reserve can only be bridged at the end of a pool, where the rest is
    // discarded. Anywhere else discarding would burn past the target.
    if unreservable_gap(left) {
        if target != pool.stats()?.capacity {
            return Err(TransportError::Misaligned {
                pool: name,
                gap: left,
            });
        }
        pool.discard_rest()?;
        return Ok(());
    }
    burn_plan(left, |chunk| match pool.reserve(chunk as usize) {
        Ok(_) | Err(EntropyError::Burned) => Ok(()),
        Err(e) => Err(e.into()),
    })
}

/// The loop of [`burn_to`]: hand `reserve` successive chunks that add up to exactly `left`, each of
/// a reservable size, stopping at the first error. `left` must not be an unreservable gap.
fn burn_plan<E>(mut left: u64, mut reserve: impl FnMut(u64) -> Result<(), E>) -> Result<(), E> {
    while left > 0 {
        let chunk = burn_chunk(left);
        reserve(chunk)?;
        left -= chunk;
    }
    Ok(())
}

/// A gap of bytes too small to reserve.
fn unreservable_gap(left: u64) -> bool {
    (1..MIN_RESERVATION as u64).contains(&left)
}

/// The next reservation of [`burn_to`] for a gap `left` that is not zero and not unreservable: as
/// large as allowed, but never leaving a remainder too small to reserve.
fn burn_chunk(left: u64) -> u64 {
    let mut chunk = left.min(MAX_RESERVATION as u64);
    if unreservable_gap(left - chunk) {
        chunk -= MIN_RESERVATION as u64;
    }
    chunk
}

/// Check a hello against the slot at `at` **before** spending it, so a message that does not
/// verify costs this side nothing and cannot move it past its peer. The caller then spends that
/// slot and verifies again on what it was actually issued.
fn check_hello_at(ep: &Endpoint, at: u64, msg: &[u8], tag: &Tag) -> Result<(), TransportError> {
    let bytes = ep.recv_auth.peek_slot(at)?;
    let mut material = Zeroizing::new([0u8; ONE_TIME_MATERIAL_LEN]);
    material.copy_from_slice(&bytes);
    verify_one_time(&material, msg, tag).map_err(|_| TransportError::Authentication)?;
    #[cfg(test)]
    between_check_and_spend::run();
    Ok(())
}

/// As [`check_hello_at`], at this side's cursor, for a message under the session's hash key: only
/// the pad half is used.
fn check_unspent(
    ep: &Endpoint,
    recv: &mut Verifier,
    msg: &[u8],
    tag: &Tag,
) -> Result<u64, TransportError> {
    let (at, slot) = peek_next_slot(&ep.recv_auth)?;
    recv.check_unspent(msg, tag, &slot[TAG_LEN..])
        .map_err(|_| TransportError::Authentication)?;
    #[cfg(test)]
    between_check_and_spend::run();
    Ok(at)
}

/// The next slot of a receive pool and its offset, not spent. A pool with too little left reports
/// it as [`Pool::reserve_slot`] would.
fn peek_next_slot(pool: &Pool) -> Result<(u64, Zeroizing<Vec<u8>>), TransportError> {
    let at = consumed(pool)?;
    match pool.peek_slot(at) {
        Err(EntropyError::OutOfRange) => Err(EntropyError::Exhausted {
            remaining: pool.stats()?.remaining,
            requested: AUTH_SLOT_LEN,
        }
        .into()),
        other => Ok((at, other?)),
    }
}

/// Test hook: a log of every position a message used, as `(party, pool, offset, length)`, so that
/// a test can check that no party ever uses a position of a pool twice, across restarts and
/// restores. Burned material is not logged: it is never used. Off unless a test names the party
/// it is acting as.
#[cfg(test)]
pub(crate) mod spend_log {
    use std::cell::{Cell, RefCell};

    use cybermesh_entropy::PoolId;

    /// One use of pool material by one party.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Use {
        pub(crate) party: u8,
        pub(crate) pool: PoolId,
        pub(crate) at: u64,
        pub(crate) len: u64,
    }

    thread_local! {
        static PARTY: Cell<Option<u8>> = const { Cell::new(None) };
        static LOG: RefCell<Vec<Use>> = const { RefCell::new(Vec::new()) };
    }

    /// Attribute what follows on this thread to `party`, and start logging.
    pub(crate) fn act_as(party: u8) {
        PARTY.with(|p| p.set(Some(party)));
    }

    /// Return what was logged on this thread so far, and clear it.
    pub(crate) fn take() -> Vec<Use> {
        LOG.with(|l| std::mem::take(&mut *l.borrow_mut()))
    }

    /// Stop logging on this thread.
    pub(crate) fn stop() {
        PARTY.with(|p| p.set(None));
        LOG.with(|l| l.borrow_mut().clear());
    }

    pub(crate) fn record(pool: PoolId, at: u64, len: u64) {
        if let Some(party) = PARTY.with(Cell::get) {
            LOG.with(|l| {
                l.borrow_mut().push(Use {
                    party,
                    pool,
                    at,
                    len,
                });
            });
        }
    }
}

/// Test hook: lets a test act as a second user of the pool between the check and the spend.
#[cfg(test)]
pub(crate) mod between_check_and_spend {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    pub(crate) fn set(f: impl FnOnce() + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn run() {
        if let Some(f) = HOOK.with(|h| h.borrow_mut().take()) {
            f();
        }
    }
}

/// Test hook: stops a catch-up at a chosen step, as a crash there would, by failing the call with
/// [`TransportError::BadEndpoint`]`("injected crash")`. What was written to the pools stays.
#[cfg(test)]
pub(crate) mod catch_up_crash {
    use std::cell::Cell;

    use super::TransportError;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Step {
        /// After the authentication pool was burned forward, before the encryption pool.
        AuthBurned,
        /// After both pools were burned forward, before the hello's slot is spent.
        Burned,
        /// After the hello's slot was spent, before the handshake goes on.
        Spent,
    }

    thread_local! {
        static AT: Cell<Option<Step>> = const { Cell::new(None) };
    }

    pub(crate) fn set(step: Step) {
        AT.with(|a| a.set(Some(step)));
    }

    pub(crate) fn clear() {
        AT.with(|a| a.set(None));
    }

    pub(super) fn hit(step: Step) -> Result<(), TransportError> {
        if AT.with(|a| a.get()) == Some(step) {
            AT.with(|a| a.set(None));
            return Err(TransportError::BadEndpoint("injected crash"));
        }
        Ok(())
    }
}

/// A handshake step that failed, and the endpoint it held (`docs/trust-fabric/design-catch-up.md`,
/// section 5).
///
/// The endpoint comes back so that its pools need not be reopened: a reopen burns up to one lease of
/// each send pool. It comes back **unsynced**, whatever the failure: before the next attempt it must
/// apply a fresh sync response ([`Endpoint::sync_request`], then [`Endpoint::resync`]), as a reopened
/// endpoint must, so a forged hello, reply or finished message can be tried against one endpoint once
/// per sync the peer answers. That is not a cap on verification attempts in general: a forged sync
/// response can be retried (`docs/trust-fabric/authentication.md`). What the step spent before it
/// failed stays spent, and its session keys are dropped and zeroized.
///
/// The error holds the endpoint's claims on its pools for as long as it lives: keep the endpoint and
/// drop the error, or a reopen of the same pools fails with [`TransportError::PoolInUse`]. Converting
/// it into a [`TransportError`] (for instance with `?`) drops the endpoint, and a reopen then burns up
/// to one lease of each send pool again.
pub struct HandshakeError {
    error: TransportError,
    // Boxed: an endpoint is large, and this travels in the `Err` of every handshake step.
    endpoint: Box<Endpoint>,
}

impl HandshakeError {
    fn new(error: TransportError, endpoint: Endpoint) -> Self {
        endpoint.synced.store(false, Ordering::Release);
        Self {
            error,
            endpoint: Box::new(endpoint),
        }
    }

    /// Why the step failed.
    #[must_use]
    pub fn error(&self) -> &TransportError {
        &self.error
    }

    /// The endpoint, unsynced.
    #[must_use]
    pub fn into_endpoint(self) -> Endpoint {
        *self.endpoint
    }

    /// Why the step failed, and the endpoint, unsynced.
    #[must_use]
    pub fn into_parts(self) -> (TransportError, Endpoint) {
        (self.error, *self.endpoint)
    }
}

impl core::fmt::Debug for HandshakeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandshakeError")
            .field("error", &self.error)
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl core::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for HandshakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.error)
    }
}

/// Keeps the reason and drops the endpoint, which releases its pools; reopening them burns up to one
/// lease of each send pool. Use [`HandshakeError::into_parts`] to keep both.
impl From<HandshakeError> for TransportError {
    fn from(e: HandshakeError) -> Self {
        e.error
    }
}

/// Run a handshake step on `ep`. On an error `ep` comes back with it, unsynced.
fn step<T>(
    ep: Endpoint,
    f: impl FnOnce(&Endpoint) -> Result<T, TransportError>,
) -> Result<(Endpoint, T), HandshakeError> {
    match f(&ep) {
        Ok(t) => Ok((ep, t)),
        Err(e) => Err(HandshakeError::new(e, ep)),
    }
}

/// Initiator before the responder's hello.
pub struct Initiator {
    ep: Endpoint,
    sid: [u8; 16],
    send_key: MacKey,
    hello: Vec<u8>,
}

impl core::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Initiator(..)")
    }
}

impl Initiator {
    /// Start a session: take this direction's hash key and hello pad and produce the hello.
    ///
    /// # Errors
    /// A [`HandshakeError`] that hands the endpoint back, unsynced, with the reason:
    /// [`TransportError::NotSynced`] if the endpoint has not applied a fresh sync response since it
    /// was opened or since a handshake on it failed (nothing is consumed: sync it and retry),
    /// [`TransportError::BadEndpoint`] if the endpoint is not an initiator, entropy errors if a
    /// pool is exhausted, [`TransportError::Randomness`].
    pub fn start(ep: Endpoint) -> Result<(Self, Vec<u8>), HandshakeError> {
        let (ep, (sid, send_key, hello)) = step(ep, |ep| {
            if ep.role != Role::Initiator {
                return Err(TransportError::BadEndpoint("not an initiator endpoint"));
            }
            ep.require_synced()?;
            let mut sid = [0u8; 16];
            getrandom::fill(&mut sid).map_err(|_| TransportError::Randomness)?; // public nonce
            let enc_start = consumed(&ep.send_enc)?;
            // The offset announced is the offset actually issued.
            let (auth_start, send_key, pad) = hello_slot(&ep.send_auth)?;
            let body = hello_body(Role::Initiator, &sid, auth_start, enc_start);
            let tag = send_key.tag(&tagged(DOM_HELLO, &[&body]), pad)?;
            let mut hello = body.to_vec();
            hello.extend_from_slice(&tag.to_bytes());
            Ok((sid, send_key, hello))
        })?;
        Ok((
            Self {
                ep,
                sid,
                send_key,
                hello: hello.clone(),
            },
            hello,
        ))
    }

    /// Give up waiting for the responder's hello and take the pools back. The hello already sent
    /// stays spent; the responder follows past it at the next handshake. The session key is
    /// dropped and zeroized. The endpoint stays synced only if all four pools are witnessed;
    /// otherwise it must resync first, as a reopened one would.
    #[must_use]
    pub fn abandon(self) -> Endpoint {
        self.ep.given_back()
    }

    /// Verify the responder's hello and produce the finished message and the session. A hello
    /// that is ahead of this side's receive pools is followed within the endpoint's [`CatchUp`]
    /// bounds, after it has verified.
    ///
    /// # Errors
    /// A [`HandshakeError`] that hands the endpoint back, unsynced, with the reason:
    /// [`TransportError::NotSynced`] if the pools were found rolled back since [`Initiator::start`];
    /// any authentication, downgrade, malformed, out-of-step or catch-up condition. The attempt is
    /// over; the hello already sent stays spent, as after [`Initiator::abandon`]. A reply that does
    /// not verify spends nothing.
    pub fn finish(self, responder_hello: &[u8]) -> Result<(Session, Vec<u8>), HandshakeError> {
        let Self {
            ep,
            sid,
            send_key,
            hello,
        } = self;
        let (ep, (recv, fin, caught_up)) = step(ep, |ep| {
            // Pools found rolled back since `start` close the gate before anything more is spent.
            ep.require_synced()?;
            let r = parse_hello(responder_hello, Role::Responder)?;
            if r.sid != sid {
                return Err(TransportError::WrongSession);
            }
            let msg = tagged(DOM_HELLO, &[&responder_hello[..HELLO_BODY], &hello]);
            let (recv_key, pad, caught_up) = follow_hello(ep, &r, &msg)?;
            let mut recv = Verifier::new(recv_key, 1);
            recv.verify(&msg, &r.tag, pad)
                .map_err(|_| TransportError::Authentication)?;
            let mut fin = vec![b'F', VERSION];
            fin.extend_from_slice(&sid);
            let t = send_key.tag(
                &tagged(DOM_FINISHED, &[&hello, responder_hello]),
                pad_slot(&ep.send_auth)?,
            )?;
            fin.extend_from_slice(&t.to_bytes());
            Ok((recv, fin, caught_up))
        })?;
        Ok((Session::new(ep, sid, send_key, recv, caught_up), fin))
    }
}

/// Responder after sending its hello, waiting for the finished message.
pub struct Responder {
    ep: Endpoint,
    sid: [u8; 16],
    send_key: MacKey,
    recv: Verifier,
    hello_i: Vec<u8>,
    hello_r: Vec<u8>,
    caught_up: (u64, u64),
}

impl core::fmt::Debug for Responder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Responder(..)")
    }
}

impl Responder {
    /// Verify the initiator's hello and produce the responder's hello.
    ///
    /// # Errors
    /// A [`HandshakeError`] that hands the endpoint back, unsynced, with the reason:
    /// [`TransportError::NotSynced`] as for [`Initiator::start`]; any authentication, downgrade,
    /// malformed, out-of-step or catch-up condition. Nothing is consumed unless the hello verifies;
    /// a hello that is ahead of this side's receive pools is then followed within the endpoint's
    /// [`CatchUp`] bounds.
    pub fn accept(ep: Endpoint, initiator_hello: &[u8]) -> Result<(Self, Vec<u8>), HandshakeError> {
        let (ep, (sid, send_key, recv, hello_r, caught_up)) = step(ep, |ep| {
            if ep.role != Role::Responder {
                return Err(TransportError::BadEndpoint("not a responder endpoint"));
            }
            ep.require_synced()?;
            let i = parse_hello(initiator_hello, Role::Initiator)?;
            let msg = tagged(DOM_HELLO, &[&initiator_hello[..HELLO_BODY]]);
            let (recv_key, pad, caught_up) = follow_hello(ep, &i, &msg)?;
            let mut recv = Verifier::new(recv_key, 1);
            recv.verify(&msg, &i.tag, pad)
                .map_err(|_| TransportError::Authentication)?;
            let enc_start = consumed(&ep.send_enc)?;
            let (auth_start, send_key, pad) = hello_slot(&ep.send_auth)?;
            let body = hello_body(Role::Responder, &i.sid, auth_start, enc_start);
            let tag = send_key.tag(&tagged(DOM_HELLO, &[&body, initiator_hello]), pad)?;
            let mut hello_r = body.to_vec();
            hello_r.extend_from_slice(&tag.to_bytes());
            Ok((i.sid, send_key, recv, hello_r, caught_up))
        })?;
        Ok((
            Self {
                ep,
                sid,
                send_key,
                recv,
                hello_i: initiator_hello.to_vec(),
                hello_r: hello_r.clone(),
                caught_up,
            },
            hello_r,
        ))
    }

    /// Give up waiting for the finished message and take the pools back. What was spent stays
    /// spent; the initiator follows past this side's hello at the next handshake. The session keys
    /// are dropped and zeroized. The endpoint stays synced only if all four pools are witnessed;
    /// otherwise it must resync first, as a reopened one would.
    #[must_use]
    pub fn abandon(self) -> Endpoint {
        self.ep.given_back()
    }

    /// Verify the initiator's finished message and open the session.
    ///
    /// # Errors
    /// A [`HandshakeError`] that hands the endpoint back, unsynced, with the reason:
    /// [`TransportError::Authentication`], [`TransportError::Malformed`],
    /// [`TransportError::WrongSession`] and the like. The attempt is over; what was spent stays
    /// spent, as after [`Responder::abandon`]. A finished message that does not verify spends nothing.
    pub fn finish(self, finished: &[u8]) -> Result<Session, HandshakeError> {
        let Self {
            ep,
            sid,
            send_key,
            mut recv,
            hello_i,
            hello_r,
            caught_up,
        } = self;
        let (ep, ()) = step(ep, |ep| {
            if finished.len() != FINISHED_LEN || finished[0] != b'F' || finished[1] != VERSION {
                return Err(TransportError::Malformed);
            }
            if finished[2..FINISHED_BODY] != sid {
                return Err(TransportError::WrongSession);
            }
            let mut t = [0u8; TAG_LEN];
            t.copy_from_slice(&finished[FINISHED_BODY..]);
            let msg = tagged(DOM_FINISHED, &[&hello_i, &hello_r]);
            let tag = Tag::from_bytes(t);
            let checked = check_unspent(ep, &mut recv, &msg, &tag)?;
            let pad = pad_slot(&ep.recv_auth)?;
            spent_what_was_checked(pad.offset(), checked + TAG_LEN as u64)?;
            recv.verify(&msg, &tag, pad)
                .map_err(|_| TransportError::Authentication)
        })?;
        Ok(Session::new(ep, sid, send_key, recv, caught_up))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Dead,
}

/// What [`Session::open`] returned.
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
    /// Authenticated, decrypted application data.
    Data(Vec<u8>),
    /// The peer's authenticated close: the stream ended cleanly.
    Closed,
}

/// An established session. Any failure while sending or receiving ends it for good.
pub struct Session {
    ep: Endpoint,
    sid: [u8; 16],
    send_key: MacKey,
    recv: Verifier,
    send_seq: u64,
    recv_seq: u64,
    sent_close: bool,
    recv_closed: bool,
    state: State,
    caught_up: (u64, u64),
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("role", &self.ep.role)
            .field("sent", &self.send_seq)
            .field("received", &self.recv_seq)
            .field("state", &self.state)
            .field("sent_close", &self.sent_close)
            .field("recv_closed", &self.recv_closed)
            .finish_non_exhaustive()
    }
}

impl Session {
    fn new(
        ep: Endpoint,
        sid: [u8; 16],
        send_key: MacKey,
        recv: Verifier,
        caught_up: (u64, u64),
    ) -> Self {
        Self {
            ep,
            sid,
            send_key,
            recv,
            send_seq: 0,
            recv_seq: 0,
            sent_close: false,
            recv_closed: false,
            state: State::Open,
            caught_up,
        }
    }

    /// Bytes this side burned to follow the peer's hello when the session was set up:
    /// `(encryption, authentication)`. Anything but zero means messages were lost before.
    #[must_use]
    pub fn caught_up(&self) -> (u64, u64) {
        self.caught_up
    }

    /// Give the pools back (for [`Endpoint::resync`] or a new session). The session's keys are
    /// dropped and zeroized. Works on terminated sessions too.
    #[must_use]
    pub fn into_endpoint(self) -> Endpoint {
        let Self { ep, .. } = self;
        ep
    }

    /// Public session identifier.
    #[must_use]
    pub fn id(&self) -> [u8; 16] {
        self.sid
    }

    /// Append a batch to one of the session's pools: [`Endpoint::replenish`] on the endpoint it
    /// holds. After [`TransportError::KeyExhausted`], both parties append the same batch, the
    /// receiving side of a direction first, and the session continues.
    ///
    /// # Errors
    /// As [`Endpoint::replenish`].
    pub fn replenish(
        &self,
        pool: PoolRole,
        at: u64,
        batch: &[u8],
    ) -> Result<Replenished, TransportError> {
        self.ep.replenish(pool, at, batch)
    }

    /// Secret bytes left for sending: `(encryption, authentication)`.
    ///
    /// # Errors
    /// Entropy errors.
    pub fn remaining_to_send(&self) -> Result<(u64, u64), TransportError> {
        Ok((
            self.ep.send_enc.stats()?.remaining,
            self.ep.send_auth.stats()?.remaining,
        ))
    }

    fn kill<T>(&mut self, e: TransportError) -> Result<T, TransportError> {
        self.state = State::Dead;
        Err(e)
    }

    fn seal_frame(&mut self, kind: u8, data: &[u8]) -> Result<Vec<u8>, TransportError> {
        if self.state == State::Dead {
            return Err(TransportError::Terminated);
        }
        if self.sent_close {
            return Err(TransportError::Closed);
        }
        if data.len() > MAX_RECORD_DATA {
            return Err(TransportError::TooLarge);
        }
        let frame_len = frame_len_for(data.len());
        // Check both pools first: failing between the two reservations would burn one pool and
        // desynchronise the pair, so that case ends the session instead.
        if self.ep.send_enc.stats()?.remaining < frame_len as u64
            || self.ep.send_auth.stats()?.remaining < AUTH_SLOT_LEN as u64
        {
            return Err(TransportError::KeyExhausted);
        }
        let mut frame = vec![0u8; frame_len];
        frame[0] = kind;
        frame[1..5].copy_from_slice(&(data.len() as u32).to_be_bytes());
        frame[5..5 + data.len()].copy_from_slice(data);
        let pad = match self.ep.send_enc.reserve(frame_len) {
            Ok(p) => {
                #[cfg(test)]
                spend_log::record(self.ep.send_enc.id(), p.offset(), frame_len as u64);
                p.into_secret()
            }
            Err(e) => return self.kill(e.into()),
        };
        for (c, p) in frame.iter_mut().zip(pad.iter()) {
            *c ^= p;
        }
        let mut rec = Vec::with_capacity(REC_HEADER + frame_len + TAG_LEN);
        rec.extend_from_slice(&rec_header(
            &self.sid,
            self.ep.dir(),
            self.send_seq,
            frame_len as u32,
        ));
        rec.extend_from_slice(&frame);
        let auth_pad = match pad_slot(&self.ep.send_auth) {
            Ok(p) => p,
            Err(e) => return self.kill(e),
        };
        let tag = match self.send_key.tag(&tagged(DOM_RECORD, &[&rec]), auth_pad) {
            Ok(t) => t,
            Err(e) => return self.kill(e.into()),
        };
        rec.extend_from_slice(&tag.to_bytes());
        self.send_seq += 1;
        Ok(rec)
    }

    /// Encrypt and authenticate `data` as the next record.
    ///
    /// # Errors
    /// [`TransportError::KeyExhausted`] and [`TransportError::TooLarge`] leave the session and
    /// the pools untouched; other errors end the session.
    pub fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.seal_frame(TYPE_DATA, data)
    }

    /// Produce the authenticated close record for this direction. Nothing more can be sent; the
    /// peer's direction is independent (half-close), so records can still be received until the
    /// peer closes too.
    ///
    /// # Errors
    /// As [`Session::seal`].
    pub fn close(&mut self) -> Result<Vec<u8>, TransportError> {
        let r = self.seal_frame(TYPE_CLOSE, &[])?;
        self.sent_close = true;
        Ok(r)
    }

    /// Verify, then decrypt, the next record from the peer. Records must arrive exactly once and
    /// in order; **any** failure ends the session.
    ///
    /// # Errors
    /// [`TransportError::Authentication`], [`TransportError::Order`],
    /// [`TransportError::WrongSession`], [`TransportError::Malformed`], entropy errors.
    pub fn open(&mut self, record: &[u8]) -> Result<Opened, TransportError> {
        if self.state == State::Dead {
            return Err(TransportError::Terminated);
        }
        if self.recv_closed {
            return Err(TransportError::Closed);
        }
        match self.open_inner(record) {
            Ok(o) => Ok(o),
            Err(e) => self.kill(e),
        }
    }

    fn open_inner(&mut self, rec: &[u8]) -> Result<Opened, TransportError> {
        if rec.len() < REC_HEADER + MIN_FRAME + TAG_LEN {
            return Err(TransportError::Malformed);
        }
        let head: &[u8; REC_HEADER] = rec[..REC_HEADER]
            .try_into()
            .map_err(|_| TransportError::Malformed)?;
        let head = parse_rec_header(head);
        if head.version != VERSION {
            return Err(TransportError::Malformed);
        }
        if head.sid != self.sid || head.dir != (self.ep.dir() ^ 1) {
            return Err(TransportError::WrongSession);
        }
        let seq = head.seq;
        if seq != self.recv_seq {
            return Err(TransportError::Order {
                expected: self.recv_seq,
                got: seq,
            });
        }
        let frame_len = head.frame_len as usize;
        if !(MIN_FRAME..=MAX_FRAME).contains(&frame_len)
            || !frame_len.is_multiple_of(WORD_LEN)
            || rec.len() != REC_HEADER + frame_len + TAG_LEN
        {
            return Err(TransportError::Malformed);
        }
        let (signed, tag_bytes) = rec.split_at(REC_HEADER + frame_len);
        let mut t = [0u8; TAG_LEN];
        t.copy_from_slice(tag_bytes);
        // A record that does not verify ends the session but spends nothing.
        let msg = tagged(DOM_RECORD, &[signed]);
        let tag = Tag::from_bytes(t);
        let checked = check_unspent(&self.ep, &mut self.recv, &msg, &tag)?;
        let auth_pad = pad_slot(&self.ep.recv_auth)?;
        spent_what_was_checked(auth_pad.offset(), checked + TAG_LEN as u64)?;
        self.recv
            .verify(&msg, &tag, auth_pad)
            .map_err(|_| TransportError::Authentication)?;
        // Authentic: now (and only now) spend the encryption pad.
        let pad = self.ep.recv_enc.reserve(frame_len)?;
        #[cfg(test)]
        spend_log::record(self.ep.recv_enc.id(), pad.offset(), frame_len as u64);
        let pad = pad.into_secret();
        let mut frame = signed[REC_HEADER..].to_vec();
        for (c, p) in frame.iter_mut().zip(pad.iter()) {
            *c ^= p;
        }
        self.recv_seq += 1;
        let (kind, len) = match frame_contents(&frame) {
            Ok(c) => c,
            Err(e) => {
                frame.zeroize();
                return Err(e);
            }
        };
        match kind {
            TYPE_DATA => Ok(Opened::Data(frame[5..5 + len].to_vec())),
            TYPE_CLOSE if len == 0 => {
                self.recv_closed = true;
                Ok(Opened::Closed)
            }
            _ => Err(TransportError::Malformed),
        }
    }
}

/// The type and data length of a decrypted frame, refused unless the data fits and the padding
/// after it is zero.
fn frame_contents(frame: &[u8]) -> Result<(u8, usize), TransportError> {
    let (&kind, rest) = frame.split_first().ok_or(TransportError::Malformed)?;
    let len = rest
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or(TransportError::Malformed)? as usize;
    let room = frame.len() - 5;
    if len > room.min(MAX_RECORD_DATA) || frame[5 + len..].iter().any(|&b| b != 0) {
        return Err(TransportError::Malformed);
    }
    Ok((kind, len))
}

#[cfg(test)]
mod adversary_tests;
#[cfg(test)]
mod catch_up_tests;
#[cfg(test)]
mod lane_tests;
#[cfg(test)]
mod refusal_tests;
#[cfg(test)]
mod slot_tests;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod verify_first_tests;

#[cfg(kani)]
mod kani_proofs;
