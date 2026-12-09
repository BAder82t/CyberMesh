//! Kani proof harnesses for the transport's encoders and offset arithmetic. Compiled only under
//! `cargo kani`. See `docs/trust-fabric/proofs-kani.md` for what each one shows and its bounds.

use super::*;
use crate::resync;

const DOMAINS: [&[u8]; 4] = [DOM_HELLO, DOM_FINISHED, DOM_RECORD, resync::DOM_SYNC];

/// A symbolic byte array.
fn any_bytes<const N: usize>() -> [u8; N] {
    let mut a = [0u8; N];
    for b in &mut a {
        *b = kani::any();
    }
    a
}

fn any_role() -> Role {
    if kani::any() {
        Role::Initiator
    } else {
        Role::Responder
    }
}

// ---- domain strings -------------------------------------------------------------------------

/// No domain string is a prefix of another (or equal to it).
#[kani::proof]
fn domains_prefix_free() {
    let mut i = 0;
    while i < DOMAINS.len() {
        let mut j = 0;
        while j < DOMAINS.len() {
            if i != j {
                assert!(!DOMAINS[j].starts_with(DOMAINS[i]));
            }
            j += 1;
        }
        i += 1;
    }
}

/// A tagged hello, finished, record and sync message are never equal, whatever follows the domain.
#[kani::proof]
#[kani::unwind(120)]
fn tagged_types_disjoint() {
    let x: [u8; 8] = any_bytes();
    let y: [u8; 8] = any_bytes();
    let n: usize = kani::any();
    let m: usize = kani::any();
    kani::assume(n <= 8 && m <= 8);
    let msgs = [
        tagged(DOM_HELLO, &[&x[..n]]),
        tagged(DOM_FINISHED, &[&x[..n]]),
        tagged(DOM_RECORD, &[&x[..n]]),
        resync::tagged(&x[..n]),
    ];
    let others = [
        tagged(DOM_HELLO, &[&y[..m]]),
        tagged(DOM_FINISHED, &[&y[..m]]),
        tagged(DOM_RECORD, &[&y[..m]]),
        resync::tagged(&y[..m]),
    ];
    let mut i = 0;
    while i < 4 {
        let mut j = 0;
        while j < 4 {
            if i != j {
                assert!(msgs[i] != others[j]);
            }
            j += 1;
        }
        i += 1;
    }
}

// ---- hello ----------------------------------------------------------------------------------

/// The hello body is injective in (role, session id, both cursors), and the strict parser reads
/// back exactly what was encoded.
#[kani::proof]
#[kani::unwind(40)]
fn hello_body_injective_and_parses_back() {
    let (r1, r2) = (any_role(), any_role());
    let (s1, s2): ([u8; 16], [u8; 16]) = (any_bytes(), any_bytes());
    let (a1, e1, a2, e2): (u64, u64, u64, u64) =
        (kani::any(), kani::any(), kani::any(), kani::any());
    let b1 = hello_body(r1, &s1, a1, e1);
    let b2 = hello_body(r2, &s2, a2, e2);
    if b1 == b2 {
        assert!(r1 == r2 && s1 == s2 && a1 == a2 && e1 == e2);
    }
    let tag: [u8; TAG_LEN] = any_bytes();
    let mut full = [0u8; HELLO_LEN];
    full[..HELLO_BODY].copy_from_slice(&b1);
    full[HELLO_BODY..].copy_from_slice(&tag);
    let h = parse_hello(&full, r1);
    assert!(h.is_ok());
    if let Ok(h) = h {
        assert!(h.sid == s1 && h.auth_start == a1 && h.enc_start == e1);
        assert!(h.tag.to_bytes() == tag);
    }
}

/// Every byte string the parser accepts is the encoding of the fields it returns: no two accepted
/// hellos read the same, and none reads two ways.
#[kani::proof]
#[kani::unwind(60)]
fn parse_hello_accepts_only_encodings() {
    let b: [u8; HELLO_LEN] = any_bytes();
    let role = any_role();
    if let Ok(h) = parse_hello(&b, role) {
        assert!(hello_body(role, &h.sid, h.auth_start, h.enc_start)[..] == b[..HELLO_BODY]);
        assert!(h.tag.to_bytes()[..] == b[HELLO_BODY..]);
    }
}

/// Injectivity of the two hello messages that are tagged. The initiator's covers its own body; the
/// responder's covers its body then the initiator's complete hello; both parts have fixed lengths,
/// so equal messages have equal parts. The two cannot be equal: their lengths differ.
#[kani::proof]
#[kani::unwind(120)]
fn hello_messages_injective() {
    let (ib1, ib2): ([u8; HELLO_BODY], [u8; HELLO_BODY]) = (any_bytes(), any_bytes());
    if tagged(DOM_HELLO, &[&ib1]) == tagged(DOM_HELLO, &[&ib2]) {
        assert!(ib1 == ib2);
    }
    let (rb1, rb2): ([u8; HELLO_BODY], [u8; HELLO_BODY]) = (any_bytes(), any_bytes());
    let (h1, h2): ([u8; HELLO_LEN], [u8; HELLO_LEN]) = (any_bytes(), any_bytes());
    if tagged(DOM_HELLO, &[&rb1, &h1]) == tagged(DOM_HELLO, &[&rb2, &h2]) {
        assert!(rb1 == rb2 && h1 == h2);
    }
    assert!(tagged(DOM_HELLO, &[&ib1]) != tagged(DOM_HELLO, &[&rb2, &h2]));
}

// ---- finished -------------------------------------------------------------------------------

/// The finished message covers both complete hellos, each of fixed length (the parser and the
/// stored hellos have exactly `HELLO_LEN` bytes): equal messages have equal hellos in the same
/// order, so swapping the two hellos changes the message unless they are equal.
#[kani::proof]
#[kani::unwind(200)]
fn finished_message_injective() {
    let (i1, r1, i2, r2): (
        [u8; HELLO_LEN],
        [u8; HELLO_LEN],
        [u8; HELLO_LEN],
        [u8; HELLO_LEN],
    ) = (any_bytes(), any_bytes(), any_bytes(), any_bytes());
    if tagged(DOM_FINISHED, &[&i1, &r1]) == tagged(DOM_FINISHED, &[&i2, &r2]) {
        assert!(i1 == i2 && r1 == r2);
    }
}

// ---- record ---------------------------------------------------------------------------------

/// The record header is injective in (session id, direction, sequence number, frame length) and
/// the reader returns what was written.
#[kani::proof]
#[kani::unwind(40)]
fn record_header_injective_and_parses_back() {
    let (s1, s2): ([u8; 16], [u8; 16]) = (any_bytes(), any_bytes());
    let (d1, d2): (u8, u8) = (kani::any(), kani::any());
    let (q1, q2): (u64, u64) = (kani::any(), kani::any());
    let (l1, l2): (u32, u32) = (kani::any(), kani::any());
    let h1 = rec_header(&s1, d1, q1, l1);
    let h2 = rec_header(&s2, d2, q2, l2);
    if h1 == h2 {
        assert!(s1 == s2 && d1 == d2 && q1 == q2 && l1 == l2);
    }
    let p = parse_rec_header(&h1);
    assert!(p.version == VERSION && p.sid == s1 && p.dir == d1 && p.seq == q1 && p.frame_len == l1);
}

/// Every header with the right version is the encoding of the fields read from it.
#[kani::proof]
#[kani::unwind(40)]
fn record_header_reads_only_encodings() {
    let h: [u8; REC_HEADER] = any_bytes();
    let p = parse_rec_header(&h);
    if p.version == VERSION {
        assert!(rec_header(&p.sid, p.dir, p.seq, p.frame_len) == h);
    }
}

/// A signed record is the header followed by `frame_len` bytes of frame. The tagged message is one
/// part over the whole signed record and the header has a fixed length, so equal tagged messages
/// give equal records, and so equal headers and equal frames. Here with frames of up to 16 bytes.
/// The harness does not read the length from the header: `open_inner`'s length check is not shown.
#[kani::proof]
#[kani::unwind(80)]
fn record_message_injective() {
    let (h1, h2): ([u8; REC_HEADER], [u8; REC_HEADER]) = (any_bytes(), any_bytes());
    let (f1, f2): ([u8; 16], [u8; 16]) = (any_bytes(), any_bytes());
    let (n1, n2): (usize, usize) = (kani::any(), kani::any());
    kani::assume(n1 <= 16 && n2 <= 16);
    let (mut r1, mut r2) = (h1.to_vec(), h2.to_vec());
    r1.extend_from_slice(&f1[..n1]);
    r2.extend_from_slice(&f2[..n2]);
    if tagged(DOM_RECORD, &[&r1]) == tagged(DOM_RECORD, &[&r2]) {
        assert!(r1 == r2);
        assert!(h1 == h2 && n1 == n2 && f1[..n1] == f2[..n2]);
    }
}

/// The frame length for any permitted payload: whole words, room for the type, length and data,
/// less than one word more than that, within `MAX_FRAME`, and it fits the header's `u32`.
#[kani::proof]
fn frame_len_arithmetic() {
    let n: usize = kani::any();
    kani::assume(n <= MAX_RECORD_DATA);
    let f = frame_len_for(n);
    assert!(f % WORD_LEN == 0);
    assert!(f >= MIN_FRAME && f >= 1 + 4 + n);
    assert!(f < (1 + 4 + n).max(MIN_FRAME) + WORD_LEN);
    assert!(f <= MAX_FRAME);
    assert!(u32::try_from(f).is_ok());
}

// ---- sync response --------------------------------------------------------------------------

/// The sync body is injective in (role, nonce, four cursors), and its fields sit where the parser
/// of `resync` reads them: role at 2, nonce at 3, cursors from `CURSORS_AT`.
#[kani::proof]
#[kani::unwind(80)]
fn sync_body_injective() {
    let (r1, r2): (u8, u8) = (kani::any(), kani::any());
    let (n1, n2): ([u8; resync::NONCE_LEN], [u8; resync::NONCE_LEN]) = (any_bytes(), any_bytes());
    let c1: [u64; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
    let c2: [u64; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
    let b1 = resync::sync_body(r1, &n1, c1);
    let b2 = resync::sync_body(r2, &n2, c2);
    if b1 == b2 {
        assert!(r1 == r2 && n1 == n2 && c1 == c2);
    }
    assert!(
        b1[0] == b'S' && b1[1] == resync::VERSION && b1[2] == r1 && b1[3..resync::CURSORS_AT] == n1
    );
    let mut k = 0;
    while k < 4 {
        let at = resync::CURSORS_AT + 8 * k;
        assert!(b1[at..at + 8] == c1[k].to_be_bytes());
        k += 1;
    }
}

// ---- offsets --------------------------------------------------------------------------------

/// `offsets_aligned` and `offsets_fault`, for any `u64` inputs: no panic or overflow, and when
/// they accept, the offsets are on boundaries, not behind, and the authentication slot lies whole
/// inside the pool, with no overflow in its end offset.
#[kani::proof]
fn check_offsets_accepts_only_in_bounds() {
    let (a, e, ra, re, ca, ce): (u64, u64, u64, u64, u64, u64) = (
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
    let aligned = offsets_aligned(a, e);
    assert!(aligned == (a & 31 == 0 && e & 7 == 0));
    let fault = offsets_fault(a, e, (ra, re), (ca, ce));
    if aligned && fault.is_none() {
        assert!(a >= ra && e >= re);
        assert!(ca >= AUTH_SLOT_LEN as u64 && a <= ca - AUTH_SLOT_LEN as u64);
        assert!(
            a.checked_add(AUTH_SLOT_LEN as u64)
                .is_some_and(|end| end <= ca)
        );
        assert!(e <= ce);
    }
    // The converse: aligned, not behind and within the pools is accepted.
    if aligned
        && a >= ra
        && e >= re
        && a.checked_add(AUTH_SLOT_LEN as u64)
            .is_some_and(|end| end <= ca)
        && e <= ce
    {
        assert!(fault.is_none());
    }
    if let Some(OffsetFault::Behind { ours, theirs, .. }) = fault {
        assert!(theirs < ours);
    }
    if ra > a {
        // The authentication pool is named, not the encryption pool (compared by first byte and
        // length: the two names differ in both).
        let Some(OffsetFault::Behind { what, ours, theirs }) = fault else {
            panic!("not behind");
        };
        assert!(ours == ra && theirs == a);
        assert!(what.len() == AUTH_POOL.len() && what.as_bytes()[0] == AUTH_POOL.as_bytes()[0]);
    }
    if fault == Some(OffsetFault::AuthExhausted) {
        assert!(a == ra);
    }
}

/// The gaps `check_offsets` hands on (`a - ra`, `e - re`) after `offsets_aligned` and
/// `offsets_fault` accept, when this side's cursors are on their boundaries, as the pools keep
/// them: the subtractions cannot underflow, and each gap is a whole number of slots (words).
#[kani::proof]
fn check_offsets_gaps_aligned() {
    let (a, e, ra, re, ca, ce): (u64, u64, u64, u64, u64, u64) = (
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
    kani::assume(ra % AUTH_SLOT_LEN as u64 == 0 && re % WORD_LEN as u64 == 0);
    kani::assume(offsets_aligned(a, e));
    kani::assume(offsets_fault(a, e, (ra, re), (ca, ce)).is_none());
    assert!(a >= ra && e >= re);
    assert!((a - ra) % AUTH_SLOT_LEN as u64 == 0);
    assert!((e - re) % WORD_LEN as u64 == 0);
}

/// The reservation plan of `burn_to` for one step, for any gap: if the gap is neither zero nor
/// unreservable, the chunk is a reservable size no larger than the gap, leaves nothing too small
/// to reserve, and keeps word alignment. Applied repeatedly the gap strictly decreases, so the
/// loop ends having burned exactly the gap.
#[kani::proof]
fn burn_chunk_step() {
    let left: u64 = kani::any();
    kani::assume(left > 0 && !unreservable_gap(left));
    let chunk = burn_chunk(left);
    assert!(chunk >= MIN_RESERVATION as u64 && chunk <= MAX_RESERVATION as u64);
    assert!(chunk <= left);
    let rest = left - chunk;
    assert!(rest == 0 || rest >= MIN_RESERVATION as u64);
    assert!(rest < left);
    if left % WORD_LEN as u64 == 0 {
        assert!(chunk % WORD_LEN as u64 == 0 && rest % WORD_LEN as u64 == 0);
    }
}

/// An aligned gap is never unreservable, so the end-of-pool discard branch of `burn_to` is
/// reached only through a cursor or target off a word boundary.
#[kani::proof]
fn burn_aligned_gap_is_reservable() {
    let (target, consumed): (u64, u64) = (kani::any(), kani::any());
    kani::assume(target % WORD_LEN as u64 == 0 && consumed % WORD_LEN as u64 == 0);
    assert!(!unreservable_gap(target.saturating_sub(consumed)));
}

/// The production loop of `burn_to` (`burn_plan`), with the pool replaced by a counting callback,
/// for every gap up to three maximal reservations plus a margin: it ends within five steps having
/// asked for exactly the gap, every request is of a reservable size, no step leaves a remainder
/// too small to reserve, and for a word-aligned gap every request is a whole number of words.
#[kani::proof]
#[kani::unwind(7)]
fn burn_loop_covers_gap() {
    let gap: u64 = kani::any();
    kani::assume(gap <= 3 * MAX_RESERVATION as u64 + 64 && !unreservable_gap(gap));
    let mut left = gap;
    let mut burned = 0u64;
    let mut steps = 0;
    let result = burn_plan::<()>(gap, |chunk| {
        assert!(chunk >= MIN_RESERVATION as u64 && chunk <= MAX_RESERVATION as u64);
        assert!(chunk <= left);
        if gap % WORD_LEN as u64 == 0 {
            assert!(chunk % WORD_LEN as u64 == 0);
        }
        burned += chunk;
        left -= chunk;
        steps += 1;
        assert!(steps <= 5);
        // What is left can be reserved by the next step.
        assert!(!unreservable_gap(left));
        Ok(())
    });
    assert!(result.is_ok());
    assert!(burned == gap && left == 0);
}
