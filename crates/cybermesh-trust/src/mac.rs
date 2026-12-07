//! Wegman-Carter message authentication: polynomial hash over GF(2^128) plus a one-time pad.
//!
//! `tag = H_r(message) XOR pad`, where
//!
//! * `r` is a 128-bit hash key, uniform and secret, **reused** across messages;
//! * `pad` is 128 fresh uniform secret bits, **used for exactly one tag** (the receiver may check
//!   more than one candidate against it before spending it, see [`Verifier::check_unspent`]);
//! * `H_r` evaluates the message, as blocks of 16 bytes (the last zero-padded) followed by a
//!   length block, as a polynomial in `r` by Horner's rule.
//!
//! # Security statement
//!
//! For two different messages of at most `n` blocks, the difference of their hashes is a
//! non-zero polynomial in `r` of degree at most `n + 1` (the coefficient of `r` is the message
//! length, so different lengths differ; equal-length messages differ in a block). It therefore
//! vanishes for at most `n + 1` of the `2^128` keys. Subtracting any constant `d` keeps it a non-zero
//! polynomial of the same degree, so for **every** difference `d` at most `n + 1` keys give
//! `H(m) xor H(m') = d`: `H` is `(n+1)/2^128`-**almost-XOR-universal**, the property forgery
//! needs (collision-only almost-universality is not enough). McGrew and Viega's Lemma 2 proves the
//! analogous bound for GHASH, and Bernstein's Theorem 3.3 for polynomial evaluation modulo a prime
//! (`docs/trust-fabric/literature-review.md`).
//! Because the pad is fresh and uniform for every tag, a tag reveals nothing about `r`, and an
//! adversary with **unbounded computation** that sees tags and makes `q` forgery attempts
//! succeeds with probability at most `q * (n + 1) / 2^128` ([`forgery_bound`]). This is the
//! standard Wegman-Carter argument; it is not re-proved here beyond the exhaustive check in the
//! tests of the polynomial claim over a small field.
//!
//! # What must hold
//!
//! * The hash key and every pad come from [`cybermesh_entropy`] pools of purpose
//!   `Authentication` and a shared-secret provenance. Pad reuse is prevented by construction (a
//!   [`Reservation`] is consumed by use), not by trust.
//! * Failed verifications through a [`Verifier`] are counted: it refuses to verify once the budget
//!   is spent, so the bound above stays small; replace the key then. [`verify_one_time`] keeps no
//!   count, and the transport checks hellos and sync responses with it, so there the bound is the
//!   sum over every check made (`docs/trust-fabric/security-statement.md`).
//! * The two parties must use the same pad offset for the same message. Binding the session,
//!   direction and sequence number into the authenticated bytes (and therefore replay
//!   protection) is the transport's job; this module authenticates the bytes it is given.
//! * Comparison of tags is constant time; the field multiplication has no secret-dependent
//!   branches or table lookups. No timing review has been done.

use core::fmt;

use cybermesh_entropy::{Purpose, Reservation, SlotHalf};
use zeroize::Zeroize;

/// Largest message accepted, bounding the degree of the hash polynomial.
pub const MAX_MESSAGE_LEN: usize = 16 << 20;
/// Tag, hash key and pad length in bytes.
pub const TAG_LEN: usize = 16;
/// Default budget of failed verifications per key.
pub const DEFAULT_MAX_FAILURES: u32 = 1 << 16;

/// Failures. None carries key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MacError {
    #[error(
        "key and pad material must be an Authentication reservation of exactly {TAG_LEN} bytes"
    )]
    BadMaterial,
    #[error("message longer than {MAX_MESSAGE_LEN} bytes")]
    MessageTooLong,
    #[error("authentication failed")]
    Invalid,
    #[error("too many failed verifications: this key is retired and must be replaced")]
    KeyRetired,
}

/// Multiplication in GF(2^128) with the polynomial `x^128 + x^7 + x^2 + x + 1`.
/// Branch-free: masks instead of conditionals, fixed 128 iterations.
fn gf_mul(a: u128, b: u128) -> u128 {
    let (mut a, mut acc) = (a, 0u128);
    for i in 0..128 {
        acc ^= a & 0u128.wrapping_sub((b >> i) & 1);
        a = (a << 1) ^ (0x87 & 0u128.wrapping_sub(a >> 127));
    }
    acc
}

/// Horner evaluation over blocks and a final length block, generic in the field so the
/// polynomial claim can be checked exhaustively over a small field.
fn hash_with<E: Copy>(
    blocks: impl IntoIterator<Item = E>,
    len: E,
    r: E,
    zero: E,
    add: impl Fn(E, E) -> E,
    mul: impl Fn(E, E) -> E,
) -> E {
    let acc = blocks.into_iter().fold(zero, |acc, b| mul(add(acc, b), r));
    mul(add(acc, len), r)
}

fn blocks(msg: &[u8]) -> impl Iterator<Item = u128> + '_ {
    msg.chunks(TAG_LEN).map(|c| {
        let mut b = [0u8; TAG_LEN];
        b[..c.len()].copy_from_slice(c);
        u128::from_be_bytes(b)
    })
}

fn poly_hash(r: u128, msg: &[u8]) -> u128 {
    hash_with(blocks(msg), msg.len() as u128, r, 0, |a, b| a ^ b, gf_mul)
}

/// A 16-byte authenticator.
#[derive(Clone, Copy)]
pub struct Tag([u8; TAG_LEN]);

impl Tag {
    /// The raw bytes, for the wire.
    #[must_use]
    pub fn to_bytes(self) -> [u8; TAG_LEN] {
        self.0
    }
    /// From the wire. Any 16 bytes decode; validity is decided by verification.
    #[must_use]
    pub fn from_bytes(b: [u8; TAG_LEN]) -> Self {
        Self(b)
    }
}

impl PartialEq for Tag {
    /// Constant time.
    fn eq(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(&other.0)
            .fold(0u8, |d, (a, b)| d | (a ^ b))
            == 0
    }
}
impl Eq for Tag {}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tag(..)")
    }
}

/// The bytes of a 16-byte `Authentication` reservation used in the role `used_as`. Half of an
/// authentication slot is refused in the other half's role.
fn material(res: &Reservation, used_as: SlotHalf) -> Result<[u8; TAG_LEN], MacError> {
    if res.purpose() != Purpose::Authentication
        || res.len() != TAG_LEN
        || res.slot_half().is_some_and(|h| h != used_as)
    {
        return Err(MacError::BadMaterial);
    }
    let mut b = [0u8; TAG_LEN];
    b.copy_from_slice(res.as_bytes());
    Ok(b)
}

/// The reusable hash key. Zeroized on drop, redacted in `Debug`, not `Clone`.
pub struct MacKey {
    r: u128,
}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacKey(..)")
    }
}

impl Drop for MacKey {
    fn drop(&mut self) {
        self.r.zeroize();
    }
}

impl MacKey {
    /// Build the key from a 16-byte `Authentication` reservation (consumed).
    ///
    /// # Errors
    /// [`MacError::BadMaterial`] for any other purpose or length.
    pub fn from_reservation(res: Reservation) -> Result<Self, MacError> {
        let mut b = material(&res, SlotHalf::Key)?;
        let r = u128::from_be_bytes(b);
        b.zeroize();
        Ok(Self { r })
    }

    fn raw_tag(&self, msg: &[u8], pad: &Reservation) -> Result<[u8; TAG_LEN], MacError> {
        let mut p = material(pad, SlotHalf::Pad)?;
        let t = self.tag_with_pad(msg, &p);
        p.zeroize();
        t
    }

    /// Tag with pad bytes the caller already holds. The caller guarantees one tag per pad.
    pub(crate) fn tag_with_pad(
        &self,
        msg: &[u8],
        pad: &[u8; TAG_LEN],
    ) -> Result<[u8; TAG_LEN], MacError> {
        if msg.len() > MAX_MESSAGE_LEN {
            return Err(MacError::MessageTooLong);
        }
        Ok((poly_hash(self.r, msg) ^ u128::from_be_bytes(*pad)).to_be_bytes())
    }

    /// Key from raw bytes the caller took from an `Authentication` reservation.
    pub(crate) fn from_key_bytes(b: &[u8; TAG_LEN]) -> Self {
        Self {
            r: u128::from_be_bytes(*b),
        }
    }

    /// Tag `msg`, spending `pad` (a 16-byte `Authentication` reservation, consumed).
    ///
    /// # Errors
    /// [`MacError::BadMaterial`] or [`MacError::MessageTooLong`].
    pub fn tag(&self, msg: &[u8], pad: Reservation) -> Result<Tag, MacError> {
        self.raw_tag(msg, &pad).map(Tag)
    }
}

/// Verifies tags under one key and counts failures, retiring the key when the budget is spent.
#[derive(Debug)]
pub struct Verifier {
    key: MacKey,
    failures: u32,
    max_failures: u32,
}

impl Verifier {
    /// `max_failures` bounds how many forgery attempts the key will absorb.
    #[must_use]
    pub fn new(key: MacKey, max_failures: u32) -> Self {
        Self {
            key,
            failures: 0,
            max_failures,
        }
    }

    /// Failed verifications so far.
    #[must_use]
    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// Check `tag` on `msg` against pad bytes the caller has read **without spending them**, so
    /// that nothing is consumed for a message that does not verify. A mismatch is counted like any
    /// other. This is a check only: the caller must still spend the pad before acting on the
    /// message, and these bytes must never be used to make a tag.
    ///
    /// # Errors
    /// [`MacError::Invalid`] on mismatch (counted), [`MacError::KeyRetired`],
    /// [`MacError::BadMaterial`] if `pad` is not 16 bytes, [`MacError::MessageTooLong`].
    pub fn check_unspent(&mut self, msg: &[u8], tag: &Tag, pad: &[u8]) -> Result<(), MacError> {
        if self.failures >= self.max_failures {
            return Err(MacError::KeyRetired);
        }
        let pad: &[u8; TAG_LEN] = pad.try_into().map_err(|_| MacError::BadMaterial)?;
        if Tag(self.key.tag_with_pad(msg, pad)?) == *tag {
            Ok(())
        } else {
            self.failures = self.failures.saturating_add(1);
            Err(MacError::Invalid)
        }
    }

    /// Check `tag` on `msg`, spending `pad` (consumed even when the tag is wrong: it is spent).
    ///
    /// A bad `pad` reservation is not a forgery attempt and is not counted.
    ///
    /// # Errors
    /// [`MacError::Invalid`] on mismatch (counted), [`MacError::KeyRetired`] once
    /// `max_failures` mismatches have happened, [`MacError::BadMaterial`],
    /// [`MacError::MessageTooLong`].
    pub fn verify(&mut self, msg: &[u8], tag: &Tag, pad: Reservation) -> Result<(), MacError> {
        if self.failures >= self.max_failures {
            return Err(MacError::KeyRetired);
        }
        let want = Tag(self.key.raw_tag(msg, &pad)?);
        if want == *tag {
            Ok(())
        } else {
            self.failures = self.failures.saturating_add(1);
            Err(MacError::Invalid)
        }
    }
}

/// Length of the material of a one-time tag: a 16-byte hash key, then a 16-byte pad.
pub const ONE_TIME_MATERIAL_LEN: usize = 2 * TAG_LEN;

fn one_time(material: &[u8; ONE_TIME_MATERIAL_LEN]) -> (MacKey, [u8; TAG_LEN]) {
    let (k, p) = material.split_at(TAG_LEN);
    let (mut key, mut pad) = ([0u8; TAG_LEN], [0u8; TAG_LEN]);
    key.copy_from_slice(k);
    pad.copy_from_slice(p);
    let mk = MacKey::from_key_bytes(&key);
    key.zeroize();
    (mk, pad)
}

/// Tag `msg` with **single-use** material: a fresh hash key followed by a fresh pad, both used for
/// this one message and never again. Because the key is not reused, a forger who has seen the
/// tag succeeds with probability at most `(blocks + 1) / 2^128` ([`forgery_bound`] with one
/// attempt). Using the same material for two different messages voids that bound.
///
/// # Errors
/// [`MacError::MessageTooLong`].
pub fn tag_one_time(material: &[u8; ONE_TIME_MATERIAL_LEN], msg: &[u8]) -> Result<Tag, MacError> {
    let (key, mut pad) = one_time(material);
    let t = key.tag_with_pad(msg, &pad);
    pad.zeroize();
    t.map(Tag)
}

/// Check a tag made with [`tag_one_time`] under the same material, in constant time. The
/// verifier may check the same tag more than once; only the party that tags must never reuse the
/// material.
///
/// # Errors
/// [`MacError::Invalid`], [`MacError::MessageTooLong`].
pub fn verify_one_time(
    material: &[u8; ONE_TIME_MATERIAL_LEN],
    msg: &[u8],
    tag: &Tag,
) -> Result<(), MacError> {
    if tag_one_time(material, msg)? == *tag {
        Ok(())
    } else {
        Err(MacError::Invalid)
    }
}

/// Upper bound on the probability that an unbounded adversary forges a tag, after `attempts`
/// failed verifications, for messages of at most `max_message_len` bytes:
/// `attempts * (blocks + 1) / 2^128`, with `blocks = ceil(len / 16)` plus the length block.
#[must_use]
pub fn forgery_bound(max_message_len: usize, attempts: u64) -> f64 {
    let degree = max_message_len.div_ceil(TAG_LEN) as f64 + 1.0;
    attempts as f64 * degree * 2f64.powi(-128)
}

#[cfg(test)]
mod tests;
