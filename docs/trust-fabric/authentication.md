# Trust Fabric: authentication

Status: experimental, unaudited. Implemented in `crates/cybermesh-trust` (`mac` module).

## Construction

Wegman-Carter: `tag = H_r(message) XOR pad`.

* `H_r` splits the message into 16-byte blocks (the last zero-padded), appends a length block,
  and evaluates the result as a polynomial in the key `r` over GF(2^128) (polynomial
  `x^128 + x^7 + x^2 + x + 1`) by Horner's rule. This is not GHASH or Poly1305 and is not
  compatible with them.
* `r` is 16 secret uniform bytes, reused across messages.
* `pad` is 16 fresh secret uniform bytes per tag, taken from a `cybermesh-entropy` pool of
  purpose `Authentication`, or from the pad half of a slot of a `SlottedAuthentication` pool (the
  transport). A `Reservation` is consumed by use, so a pad cannot be used twice.
* The receiver recomputes the tag with its own copy of `r` and the matching pad, compares in
  constant time, and counts a mismatch as a failed attempt. The transport checks against the pad
  **before spending it** (`Verifier::check_unspent`) and spends it only for a message that verifies.

## Security statement

For two different messages of at most `n` blocks the hash difference is a non-zero polynomial
in `r` of degree at most `n + 1` (the length block makes different lengths differ; equal
lengths differ in some block). Subtracting any constant keeps it non-zero of the same degree, so for
**every** difference `d` at most `n + 1` keys give `H(m) xor H(m') = d`: `H` is
`(n+1)/2^128`-**almost-XOR-universal**, which is what forgery needs (collision-only
almost-universality is not enough). The same bound is proved for GHASH (McGrew and Viega, Lemma 2)
and, for a prime field, by Bernstein (Theorem 3.3); both were read in full text
(`literature-review.md`). With a fresh uniform
pad per tag, tags reveal nothing about `r`, and an adversary with **unbounded computation**
that makes `q` forgery attempts succeeds with probability at most `q (n+1) / 2^128`
(`forgery_bound`). With the defaults (16 MiB messages, 65,536 allowed failures) that is below
`2^-90`.

Evidence: the polynomial claim is checked **exhaustively over GF(2^8)** with the same construction:
for any two different messages of up to 3 blocks and **every** difference, at most 4 of 256 keys
produce it. Removing the length block makes that test and the padding-ambiguity test fail. The claim
is also proved in Lean over any finite field, and on byte strings with this padding
(`proofs-lean.md`, `card_hash_sub_eq_le`). The step from an almost-XOR-universal hash masked by a
fresh one-time pad to an unconditionally secure MAC, with the hash key **reused** across messages,
is credited to Wegman and Carter (1981), **whose text could not be read** for this review. Portmann
(2014, Theorem 6 and Corollary 7, read in full text) proves it in a composable framework: `n`
messages tagged under one hash key from an `ε`-almost-XOR-universal family, each tag masked by a
fresh pad, are `nε`-secure, in a completely asynchronous network when the key is destroyed
afterwards, with each message checked once against its own pad (`security-statement.md`). Stinson's
Theorem 3.2 covers the different, strongly-universal case. The argument above, that this hash is
almost-XOR-universal, was written for this repository and has had no independent review.

**Several attempts against one unspent pad.** Checking before spending lets more than one forgery
attempt meet the same key and pad. The bound does not change: until some attempt is accepted every
answer is the same refusal, so the attempts of an adaptive forger could have been listed in advance,
and the union bound over `q` of them is again `q (n+1) / 2^128`, **where each position is used in
one role**. `q` counts every failed check over the life of the material. The transport does not cap
or total it: a failure ends the handshake attempt or the session, but a forged sync response can be
retried against one request. The claim rests on `q (n+1) / 2^128` staying negligible for any number
of attempts that can be delivered. This is the case Portmann's theorem does not cover, because there
each pad meets one check (`security-statement.md`, P4). The bound is machine-checked in Lean for a
model of the checks of one direction (`proofs-lean.md`, `prob_forged_le`); the argument and the
model have had no independent review.

**One role for every position.** A receiver that checks before spending, and one that has fallen
behind or is told an offset by a message it has not yet verified, reads material it did not choose.
If the sender had used those bytes in another role (a pad read as a key), the argument above would
not apply. The transport therefore uses authentication pools only in 32-byte slots, a key half then
a pad half, and the pool enforces the layout (`design-auth-slots.md`, which gives the argument for a
forged check against any slot, including a key and pad taken from slots the sender used for
different keys). The bound for each case it lists is part of the Lean theorem above, which assumes
the slot layout (key and pad halves are separate positions) rather than proving that the pool
enforces it. Neither has had an independent review.

## What must hold

* Key and pads come from pools whose provenance is a shared secret (provisioned or QKD), never
  pseudorandom or public (`cybermesh-entropy` refuses those). Both parties need identical
  material and must use the same pad offset for the same message.
* Failures are bounded per key: `Verifier` stops verifying once its budget is spent (`KeyRetired`)
  and the key must be replaced. `Verifier::verify` spends the pad on a failed check too;
  `Verifier::check_unspent` spends nothing.
* A failed verification does not tell which of message, tag or pad was wrong.

## What it is not

* **Pairwise and symmetric.** The receiver holds the same key and could forge, so a tag
  convinces only the receiver: no public verifiability, no non-repudiation, no use as a
  signature. Governance and identity signatures in CyberMesh stay Ed25519.
* **Not replay or order protection by itself.** It authenticates exactly the bytes given.
  Binding session id, direction and sequence number into those bytes is the transport's job
  (not built yet).
* **Shares are authenticated separately**, see the next section.
* Key material is consumed: authentication costs 16 bytes of pad per message plus the key. The
  transport spends a 32-byte slot per message (`design-auth-slots.md`).
* The multiplication has no secret-dependent branches or tables, but there has been no timing
  review, and `unsafe` is forbidden but compiler output has not been inspected.

## Authenticated shares (`shares` module)

Information checking in the Rabin-Ben-Or style. A dealer tags each share of a sharing with a MAC
key the holder never sees; the verifier who will reconstruct holds a copy of the same material
from a pairwise `Authentication` pool. The holder keeps `(share, tag)` and presents both.

* One reservation per dealing, `16 * (1 + n)` bytes: a fresh hash key and one pad per holder
  slot (slot = share index - 1). The authenticated bytes are a domain string, the pool id, the
  block offset and the share's full encoding (set, epoch, threshold, index, length, data), so a
  tag cannot be moved to another share, index, set, epoch or dealing.
* The verifier checks every presented share and drops the ones that fail **before**
  reconstruction, then reconstructs from the authentic ones, cross-checking any beyond the
  threshold. The result is the dealer's secret or an error. With 3-of-5 shares and any two
  altered, all 10 combinations recover the real secret and name the bad shares; plain
  Reed-Solomon decoding returned a wrong secret for 6 of those 10 (`limitations.md`). With three
  altered the result is `TooFewAuthentic`, never a wrong secret.
* Every mismatch counts against a failure budget; a spent budget retires the dealing's material.

Limits: a valid tag only says the dealer issued this share unchanged. A **dishonest dealer** that
tags shares of different polynomials is caught only when more than `k` shares are presented (the
consistency check); with exactly `k` it goes unnoticed (a test shows both). Verifiable secret
sharing is not built. Only the verifier holding the material can check a tag (no public
verification), and each verifier needs its own pairwise material. **Proactively refreshed
shares carry no tag**: authenticated refresh is not built, and a refreshed sharing must be
re-dealt to be authenticated. The verifier's block lives in memory only; if it is lost the
dealing can no longer be checked and verification fails closed.
