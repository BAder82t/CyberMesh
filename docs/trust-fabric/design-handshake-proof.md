# Design: a security statement, proofs and a machine-checked model for the transport (known issue #3)

Status: **accepted as proposed; steps 1 to 4 are done** (`security-statement.md`,
`proofs-lean.md`, `proofs-tamarin.md`, `proofs-kani.md`); step 5 was tried and stopped (the
module does not translate unchanged); step 6 is done (the Evidence section of
`transport-protocol.md` and the review package `review-transport.md`); no review has taken place.
Experimental, unaudited. Known issue #3 asks for "a
composable security statement and proof for the whole protocol, and a machine-checked model". This
design produces the statement, machine-checked proofs of its mathematical core and a machine-checked
model of the protocol. It **does not close #3**: closing needs an independent review of all three,
and the assumptions it states (no restore, provenance) are known issues #1 and #4. Erasure (#5)
matters only for past traffic after a compromise, which the statement does not claim.

## 1. The gap

What exists today for the handshake and records (`transport-protocol.md`):

* unit, mutation and property tests;
* a bounded TLA+ model of pool cursors and resynchronisation, which does not model the handshake's
  transcript binding, record encryption or the MAC (`formal-model.md`, "What this does not show");
* written arguments for the MAC (`authentication.md`) and for authentication slots
  (`design-auth-slots.md`), neither reviewed;
* the step from one MAC to many messages under one hash key rests on Wegman and Carter (1981), whose
  text could not be read (`literature-review.md`, `wegmancarter1981`, V1).

## 2. Approach: use a published composable result and prove only what differs

Proving the whole protocol from first principles is not necessary. Portmann, "Key recycling in
authentication" (IEEE Transactions on Information Theory 60(7), 2014; arXiv:1202.1229), treats
Wegman-Carter authentication in the Abstract Cryptography framework of Maurer and Renner, which is
composable. Its theorems and their proofs were read in full text (arXiv v3; what was read is recorded
in `literature-review.md`, `portmann2014recycling`):

* Theorem 6 and Corollary 7: authenticating `n` messages with **one** hash function, each tag masked
  by a fresh one-time pad, with an `ε`-almost-XOR-universal hash family, is `nε`-secure "in a
  completely asynchronous network";
* the adversary learns whether each corrupted message was accepted, and that leak is accounted for;
* Theorem 8: for a `1/|T|`-almost-XOR-universal family and `n <= |T|`, an attack reaches `n/|T|`, so
  `nε` is tight in that case.

The polynomial hash in `cybermesh-trust` is claimed to be `(n+1)/2^128`-almost-XOR-universal
(`authentication.md`). If that claim holds, the transport's tags fall under Portmann's theorem
**except where the transport differs from his model**. Each difference is a separate proof obligation:

| # | Where the transport differs | Obligation | Discharged by |
|---|---|---|---|
| D1 | A message is checked **before** its pad is spent, so several forgery attempts can meet one pad. Portmann's model gives one attempt per fresh pad | `q` adaptive attempts against one unspent pad, each refused alike, succeed with probability at most `q(n+1)/2^128` | Lean proof (section 4, T2) |
| D2 | Authentication slots: a receiver may check against a key half and pad half the sender used for other messages, or not at all | the three cases of `design-auth-slots.md`, section 4 | Lean proof (T3) |
| D3 | The hash key of a direction is the key half of its hello slot; the hello, the finished message and every record of that session are tagged under it; it is never used by another session. But a receiver can check against pads the sender spends later in another session (after `abandon`, `into_endpoint` or a failed record check) | one bound over all checks of a lane instead of per-session composition | statement (`security-statement.md`, P3 and P4) |
| D4 | Transcript binding without a hash: tags cover byte strings, including the peer's complete hello | the encodings are injective and the domain strings separate message types | Kani on the Rust encoders (T5; `proofs-kani.md`); Tamarin assumes it |
| D5 | Cursors are named by the peer; catch-up, resync, abandon and lanes change state between sessions | no position is used twice or in two roles; injective agreement on the transcript; records in order | Tamarin model (section 5) |
| D6 | The material is uniform, secret, shared by two parties and never restored | stated as an assumption | known issues #1 and #4 |
| D8 | The pools refuse any region holding an all-zero 8-byte word (the erased marker), so the material used is not exactly uniform | a term `W / 2^64` over the words used; it dominates the bound and is a real leak | statement (section 1, P4 step 1); removing it needs another erased marker |
| D7 | Arithmetic is in GF(2^128) with `x^128 + x^7 + x^2 + x + 1` | the polynomial is irreducible and the code multiplies in that field | source for irreducibility (the GCM polynomial); tests today, Aeneas optionally (T6) |

One-time-pad encryption of the frame then turns an authenticated channel and a shared key into a
confidential one, with no error (Portmann and Renner 2014, section 2.2, for a channel that always
delivers; `security-statement.md`, P6, for the extension).

## 3. The statement (draft; the final form is `security-statement.md`)

Resources: for each lane, the four pools as a key resource that hands out each position once, in
one role; an insecure channel controlled by the adversary.

Constructed: for each session, an agreement on the session id and both cursors, and one channel per
direction that leaks only frame lengths and record boundaries, lets the adversary delay, drop or cut
it, and delivers in order with an authenticated close.

Distance from the ideal, under assumptions D6 and D7: at most the sum, over every check performed, of
`(n_i + 1)/2^128`, where `n_i` is the number of blocks of the longer message in that check, plus the
zero-word term of D8. Not claimed: availability, liveness of resync, protection after a restore, side
channels, and secrecy of past traffic beyond what erasure gives (issue #5).

## 4. Work, in order (one pull request each)

1. **Done: read and state.** Portmann's theorems and proofs, and the composable one-time pad
   (Portmann and Renner 2014, section 2.2), read in full text. Write the statement as
   `security-statement.md`, map every row of "Guarantees" in `transport-protocol.md` to it, and
   record the sources in `literature-review.md` with their verification level.
2. **Done: Lean 4 with Mathlib**, in `formal/lean/` (`proofs-lean.md`). The bounds of T2 and T3 were
   proved as one theorem, `prob_forged_le`, for one direction. It covers the checks an adversary
   makes along the path where all its forgeries are refused, and it lets the sender's use of pads
   and keys depend on what the adversary saw. That this path is what an adaptive forger faces, and
   combining the two directions, remain arguments (`proofs-lean.md`, section 4). The GF(2^8) edge
   cases became `noLen_collides` and `card_hash_nil`. As planned:
   * T1: the length-block polynomial hash is `(n+1)/|F|`-almost-XOR-universal over any finite field
     `F` (Mathlib's bound on the roots of a non-zero polynomial);
   * T2 (D1): against one unspent pad and a fixed hash key, an adaptive forger whose attempts are
     all answered by the same refusal until one is accepted succeeds with probability at most `qε`;
   * T3 (D2): the three cases of `design-auth-slots.md`, including the edge cases a written argument
     can miss (an empty or all-zero message, two key halves that are equal);
   * T4: tags made with fresh uniform pads are independent of every key half. The proofs run in CI
     (`.github/workflows/lean.yml`, only when they change).
3. **Tamarin**, in `formal/tamarin/`: both roles, records and close; the pools as global state
   handing out slots; check before spend; catch-up within bounds; abandon; lanes. Lemmas: injective
   agreement on both hellos for both roles; records accepted only in the order sent; downgrade,
   reflection and cross-session replay refused; no position used twice or in two roles. Tamarin is
   chosen because it handles global mutable state and an unbounded number of sessions, and supports
   XOR (Dreier, Hirschi, Radomirović and Sasse, CSF 2018). **Validation:** a restore rule added to
   the model must find the attacks already known from `known-issues.md` #1 (both parties restored;
   the restored party's first hello reusing a slot), and mutations (no transcript binding, no
   direction, no sequence number, consume before verify) must each produce an attack. A model that
   finds none of these is not trusted.
   **Done (`proofs-tamarin.md`)**, for a symbolic model with perfect tags, positions rather than
   bytes, and no catch-up bounds. The lemmas listed above are proved. Of the two restore attacks,
   the lost hello is found; both parties restored is not (Tamarin ran out of memory on its long
   trace). Of the mutations, removing the binding of the responder's hello or checking after
   spending gives an attack, and so does a record tag that does not cover the ciphertext (added as a
   control). Removing the direction gives none: each direction has its own key and pool, so the
   direction byte is a second protection. Removing the sequence number or the transcript binding gives
   no attack found, but is inconclusive: Tamarin did not finish the record agreement, or the two
   handshake agreement lemmas, within its memory and time. The expectation that every mutation
   produces an attack was wrong for the direction; for the other two it is open.
4. **Kani** on the Rust code: T5, the hello, finished and record encoders are injective and their
   domain strings differ; offset and alignment arithmetic in `check_offsets` and `burn_to` cannot
   overflow or leave a slot boundary for any `u64` input.
   **Done (`proofs-kani.md`)**: 16 harnesses, all verified in Kani 0.68.0 within bounds the
   document states (the hello, finished and record message harnesses use the real fixed part lengths and, for the
   record, frames of at most 16 bytes; `tagged_types_disjoint` uses suffixes of at most 8 bytes; the offset and `burn_to` step harnesses cover every `u64`).
   Small pure functions were extracted from the encoders, `check_offsets` and `burn_to` so that the
   harnesses run on the code the transport calls. Each property was checked to fail under a
   deliberate change to the code (17 changes; every harness has one). A workflow runs them
   (`.github/workflows/kani.yml`); that it passes in CI is to be confirmed on the pull request. Pool
   behaviour is not modelled, and frames beyond 16 bytes rest on argument.
5. **Optional: Aeneas** (Rust to Lean, as used to verify Rust code in Microsoft's SymCrypt) on the
   `mac` module: T6, the Rust code computes the hash that T1 is about. Only if the toolchain accepts
   the module without rewriting it.
   **Tried; the module does not translate unchanged, so this step stops here.** Charon (built at
   the commit Aeneas pins, 3f69bd9, v0.1.338) reads the crate unchanged. Aeneas (release
   `nightly-2026.12.09-0a8562f`) translates `gf_mul`, `hash_with` and `blocks`, but not
   `poly_hash`: "Arrow types are not supported yet", because `poly_hash` passes `gf_mul` as a
   function value to the generic `hash_with`. It emits `poly_hash` as an axiom, so the function
   that computes the tag hash has no body in Lean. Its Lean library also lacks `Iterator::fold`,
   which `hash_with` uses. A non-generic Horner loop over `u128` that calls `gf_mul` directly
   would avoid both; that is a rewrite of the module, which this step excludes.
6. **Evidence table** in `transport-protocol.md`: each guarantee, its statement, and the Lean
   theorem, Tamarin lemma, Kani harness or test behind it, plus what none of them shows. Then a
   review package. #3 stays Critical until an independent review.
   **Done:** the Evidence section of `transport-protocol.md` maps each guarantee to its statement,
   Lean theorems, Tamarin lemmas, Kani harnesses and tests, and what none of them shows;
   `review-transport.md` is the package for an independent review. No review has taken place.

## 5. Alternatives considered

| Option | Not chosen because |
|---|---|
| A proof written from scratch | Portmann's theorem already covers the core; only D1 to D7 are new |
| ProVerif | global mutable state (the pools) is harder to express there than in Tamarin's multiset rewriting |
| CryptoVerif | aimed at computational bounds; would duplicate T1 to T4 with more effort |
| EasyCrypt or SSProve (a mechanised composable proof) | the strongest result, and months of work; a later step once the statement has been reviewed |
| hax extraction of the transport to ProVerif or F* | not evaluated; the pools' file I/O would have to be modelled by hand either way |
| Change the protocol so each pad meets one attempt, inside Portmann's model | a forged message would then spend material and could move the receiver past its peer, which verify-before-consume (`design-peer-sync.md`, section 2) exists to prevent |
| Recycle the hash key across sessions, as Portmann allows | saves 16 bytes per session; not worth widening the proof |

## 6. What this would not close

* Known issue #3 itself: it needs an independent review of the statement, the proofs and the model.
* #1 (restore) and #4 (provenance): they are assumptions of the statement. #5 (erasure): the
  statement does not claim secrecy of past traffic after a compromise, which is where it matters.
* The gap between the Tamarin model and the Rust code, except where Kani or Aeneas reach the code.
* Side channels (#7) and availability.

## 7. Design choices (accepted as proposed)

| Choice | Proposed |
|---|---|
| Framework for the statement | Abstract Cryptography, following Portmann |
| Machine-checked mathematics | Lean 4 with Mathlib, in CI |
| Protocol model | Tamarin, unbounded sessions, validated by rediscovering the known attacks |
| Link to the code | Kani now; Aeneas only if it accepts the `mac` module unchanged |
| Order | statement first, then Lean (D1 and D2 carry the most risk), then Tamarin, then Kani |
