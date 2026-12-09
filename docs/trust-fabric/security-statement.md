# Trust Fabric: security statement for the transport

Status: **a statement with a proof sketch. Experimental, unaudited.** Nobody outside the project has
reviewed any part of it. The bound of P4 step 2, with P1 and the per-case bounds of P3, is
machine-checked in Lean for a model of the checks of one direction (`proofs-lean.md`). Combining the
two directions, and whether that model matches the code and the protocol, are not. The protocol
logic (agreement on the handshake, records in order, no position used twice or in two roles) is
machine-checked for a symbolic model in Tamarin, with perfect tags (`proofs-tamarin.md`). That the
encodings of tagged messages are injective is machine-checked on the Rust code by bounded model
checking in Kani, within bounds (`proofs-kani.md`); the rest is not machine-checked. It does not close known issue #3.
The parts taken from published theorems are marked as such; every other step is an argument written
for this repository and may be wrong.

## 1. The claim in brief

Within the assumptions of section 2, the transport (`transport-protocol.md`) is claimed to build,
from a lane of four pools and a network the adversary controls, sessions in which both parties agree
on the session and the cursors, and each direction is a channel that delivers in order, hides
everything except frame lengths and record boundaries, and can be cut by the adversary but not
altered. The claimed distance from that ideal, against an adversary with unbounded computation, is
at most

```text
ε_total = sum over every tag check c performed by either party of (n_c + 1) / 2^128
        + W / 2^64
```

* `n_c` is the number of 16-byte blocks in the longer of the two messages involved in check `c`. The
  largest record's tag input is 65,603 bytes (a 29-byte domain string, a 30-byte header and a frame of
  at most 65,544 bytes), which is 4,101 blocks, so one check contributes less than `2^-115`. Checks
  that pass count too, which makes the sum an upper bound.
* `W` is the number of distinct 8-byte words of pool material that either party reserves, or reads to
  check a tag. It comes from the pools' refusal of all-zero words (assumption A2) and **dominates**: a
  largest record uses 8,197 words (8,193 of encryption pad and a 32-byte authentication slot), about
  `2^-51` per record. This term is not an artefact of the proof. An adversary who chooses the plaintext
  sees that no 8-byte word of a ciphertext equals the same word of the plaintext, which for uniform pads
  would happen with probability `2^-64` per word. Removing it would need another marker for erased
  material (`design-erased-words.md`); none is proposed here.

## 2. Setting and assumptions

**Parties and adversary.** An initiator and a responder, honest, each running the transport over its
own copy of one lane. The adversary has unbounded computation, reads every message, and can drop,
delay, reorder, replay, reflect and inject messages. It chooses the data that the applications send
(the distinguisher of the framework below gives the inputs) and sees what they receive. It cannot read
or write a party's pools, memory or witness.

**Assumptions.** The statement says nothing about a run in which one of them fails.

| # | Assumption | Where it is open |
|---|---|---|
| A1 | No pool is restored to an earlier state | known issue #1 |
| A2 | Pool bytes, as provisioned, are uniform, secret, known only to the two parties, and independent across pools and across replenished batches. The pools refuse any region holding an all-zero 8-byte word, the marker of erased material, so the material actually used is uniform only given that it has no such word; section 1 pays for that with `W / 2^64` | known issue #4 (provenance) |
| A3 | **Position discipline:** the sender uses each position of its send pools at most once and in one role: an encryption pad byte, the key half of an authentication slot, or the pad half of one | built into the pools and cursors (`design-auth-slots.md`, `design-peer-sync.md`). A bounded TLA+ model checks that no position is used twice; it has no notion of roles or byte offsets (`formal-model.md`). A symbolic Tamarin model checks both, in positions rather than bytes, with an unbounded number of sessions and no restore (`proofs-tamarin.md`, `no_auth_reuse`, `no_enc_reuse`, `recv_matches_send`) |
| A4 | The field `GF(2^128)` with `x^128 + x^7 + x^2 + x + 1` is a field (the polynomial is irreducible) and the code multiplies in it | the GCM polynomial; the code is checked by tests only |
| A5 | Timing, power and other side channels are absent | known issue #7 |

Erasure (known issue #5) is not assumed: the statement covers an adversary who never reads the pools,
so erasure matters only for the secrecy of past traffic after a later compromise, which is not
claimed.

## 3. The framework and the published results used

The framework is Abstract Cryptography (Maurer and Renner, 2011), as used by Portmann. A protocol
**constructs** an ideal resource `S` from a real resource `R` within `ε` (`portmann2014recycling`,
Definition 4) if (i) with honest behaviour at the adversary's interface, the protocol attached to `R`
and `S` cannot be told apart with advantage above `ε`, and (ii) there is a simulator such that the
protocol attached to `R` and `S` with the simulator attached cannot be told apart with advantage above
`ε`, by any distinguisher of any computational power. Distances obey the triangle inequality, and
attaching any further system to both sides cannot increase them (Eqs. (7) and (8)).

**Result 1: Wegman-Carter authentication with one hash key** (`portmann2014recycling`, arXiv v3; the
theorems and proofs used were read in full text). Messages `x_i` are tagged `t_i = h_k1(x_i) XOR k2_i`,
with one hash key `k1` for all of them, a fresh pad `k2_i` per message, and `{h_k}` an
`ε`-almost-XOR-universal family (Definition 2). Theorem 6: the protocol for `n` messages constructs an
authentic channel for `n` messages, in which the adversary decides for each message whether it is
delivered or replaced by an error, within `nε`. Corollary 7: when `k1` is destroyed after the `n`
messages instead of being recycled, the same holds "in a completely asynchronous network". The
adversary learns whether each corrupted message was accepted. Theorem 8 shows that for a family that is
`1/|T|`-almost-XOR-universal, and `n <= |T|`, an attack using exactly that information reaches `n/|T|`;
it says nothing about other values of `ε`. **In that model the receiver checks the `i`-th message it
receives against the `i`-th pad, once.** The proof's technique: on every transcript in which all
corrupted messages are refused, the real system is no more likely than the ideal one, so the distance is
the probability that a corrupted message is accepted. Section 2.3 adds that `h_k1(x) XOR k2` is then
`ε`-almost-strongly-universal, and Lemma 9 that such a family authenticates one message within `ε`.

**Result 2: the one-time pad** (`portmannrenner2014`, section 2.2, read in full text). Encrypting `x`
as `x XOR k` with a uniform key of the same length, and sending the result over an authentic channel
that always delivers, constructs a secure channel that leaks only `|x|`, with no error.

The transport does not fit Result 1 session by session, because a receiver can check against material
that the sender uses later, in another session (P3). The sketch below therefore applies Portmann's
technique **once, over all checks of a lane**, instead of composing per-session results.

## 4. Proof sketch

**P1. The hash.** `h_r` splits a message into 16-byte blocks, appends a length block and evaluates
by Horner's rule: `h_r(m) = b_1 r^(n+1) + ... + b_n r^2 + L r` in `GF(2^128)` (`cybermesh-trust`,
`mac` module). It has no constant term, and `L`, the length in bytes, is never zero for a message
the transport tags, since each starts with a domain string. For different messages of at most `n`
blocks, `h_r(m) XOR h_r(m')` is a non-zero polynomial in `r` of degree at most `n + 1`, so the
family is `(n+1)/2^128`-almost-XOR-universal (`authentication.md`; checked exhaustively over
`GF(2^8)` for up to 3 blocks; proved in Lean over any finite field and on byte strings with the
code's padding, `proofs-lean.md`). For a non-empty `m'`, `h_x(m')` is also a non-constant polynomial
in `x`, so it takes any given value for at most `n + 1` keys.

**P2. One session on the honest path is Result 1.** A direction's tags in one session are
`t = h_r(m) XOR P`, where `r` is the key half of that direction's hello slot and each message (the hello,
the initiator's finished message, every record) takes the pad half of its own slot, in order. `r` is
held only by the session and zeroized when the session is dropped, and its slot is spent (A3). Without
interference this is Corollary 7 with `k1 = r`. It identifies the transport with a published
construction; the bound below does not rely on composing it session by session.

**P3. Which key and pad a check uses.** Every check takes a key half `x` and a pad half `P` of the
receiving direction's authentication pool. A hello or a sync response is checked against the slot the
message names, before the message is verified. A finished message or a record is checked under the
session key `r`, against the pad half of the slot at the receiver's own cursor, which need not be where
the sender is:

* after an `abandon`, the initiator's next hello takes the slot the finished message would have used,
  while a responder still holding the old session checks a forged finished message against that slot's
  pad half under the old key;
* the same happens when one side returns its session's pools (`into_endpoint`) while the other's session
  is open;
* a failed record check spends nothing, so its slot can later carry a hello.

So the pad half of a check may have carried a tag of the sender under the same key half, a tag under
another key half, or nothing. `design-auth-slots.md`, section 4, bounds each case: given all that
the adversary has seen, a check of `(m', t')` that is not the sender's own pair on that material is
accepted with probability at most `(n+1)/2^128`, using P1 and the fact that a pad half is never a
key and a key half is never a pad (A3). The argument covers checks of any message type against slots
used for any message type. **The bound for each case is machine-checked in Lean as part of
`prob_forged_le` (`proofs-lean.md`); which key and pad each check uses in the transport is an
argument. Not reviewed.**

**P4. One bound over all checks of a lane.** The argument moves through three systems.

1. *No zero-word refusal.* Replace the pools by ones that hand out the same bytes without refusing
   all-zero words. The two behave identically unless a word of fresh material that is reserved or
   read is all zero (erased words lie below the cursors and are never handed out again), which for
   uniform bytes has probability at most `W / 2^64` (union bound over the words). This covers
   condition (i) of Definition 4 as well: without an adversary, the real system fails only when such
   a word ends a session.
2. *Exact checks.* Replace every check by one that accepts exactly the pair `(m', t')` the sender
   made with the same key half and pad half, and refuses everything else. The two systems differ
   only on the event `F` that a check accepts some other pair. Until `F` happens, every check the
   adversary causes is refused whatever the material, so its attempts on that path are a fixed
   function of its coins and of the genuine messages, tags and ciphertexts. Those are uniform and
   independent of every key half: each tag is masked by a pad half used once, each frame by
   encryption bytes used once (A2, A3; Portmann's Eq. (4)), and in this system a check reveals
   nothing else. A union bound over the checks on that path, with P3 for each, gives `Pr[F] <= sum
   of (n_c + 1)/2^128`. This is Portmann's technique applied once, over every check of every session
   and sync response of the lane, including several checks against one unspent pad, which Result 1
   does not cover (`design-handshake-proof.md`, D1). A check made before the sender has used its pad
   is in the case "carried nothing" of P3. **Machine-checked in Lean for one direction, in the model
   of `proofs-lean.md` (`prob_forged_le`, with one `n` for all checks). That theorem counts a check
   of a pair the sender makes only later as genuine. Such a check is accepted only by guessing a tag
   not yet sent, so through the theorem the per-check term is `n + 2`. The step from a real
   adversary to its all-refused path, combining the two directions, and the model's match with the
   protocol are arguments. Not reviewed.**
3. *Simulated.* With exact checks, the adversary's view is the genuine headers, uniform tags and
   uniform ciphertexts of the right lengths, and which of its messages were refused. A simulator
   that outputs uniform strings and refuses everything except a genuine pair delivered against its
   own material reproduces it exactly, so system 2 equals the ideal resource with that simulator.

The triangle inequality adds the two steps. Lanes use distinct pools that are independent (A2), so
their bounds add as well.

**P5. Ending and abandoning.** A session ends at its first failed check, and an unanswered handshake can
be abandoned. Neither needs its own step: the positions they leave unspent are used later by the
sender, and every check against them, before or after, is one of the checks counted in P4.

**P6. Records are confidential.** P4, step 3, is Result 2's argument applied to all records at once, in a
channel where the adversary may replace a message by an error: a frame XORed with encryption bytes used
once is uniform, and the receiver decrypts only a genuine record, with the bytes the sender used for it,
because the handshake fixed both encryption cursors (P7) and both sides then advance by the frame length,
which is inside the tagged header. What leaks is the frame length (the data length plus 5, rounded up to
a multiple of 8, at least 8), the public header fields (session id, direction, sequence number), and the
`W / 2^64` of section 1.

**P7. Agreement on the handshake.** The responder's hello is tagged over its own header **and the
initiator's complete hello**; the finished message over both complete hellos. Domain strings separate
the message types (`cybermesh-transport v2 hello`, `... v2 finished`, `... v2 record`, `... v3 sync`;
none is a prefix of another), and every field has a fixed length or an explicit length, so a tagged byte
string decodes to one message (D4; checked on the Rust encoders by Kani, within the bounds of `proofs-kani.md`). In system 2 of P4, an
initiator accepts the responder's hello only if the responder sent it in answer to exactly the
initiator's hello, and a responder accepts the finished message only if the initiator received its hello
unchanged. Session id, profile, role and both parties' cursors are inside those bytes. In the real system
this holds up to `ε_total`. **Argument written here, not reviewed.** The agreement itself is
machine-checked for a symbolic model with perfect tags (`proofs-tamarin.md`, `init_agreement`,
`resp_agreement`); the step from perfect tags to `ε_total` is this argument.

**P8. Sync responses.** A sync response is tagged with a whole slot of its own (a fresh hash key and a
fresh pad, `tag_one_time`) over a body that includes the request's nonce: standard Wegman-Carter
authentication with a fresh key per message, the case of Lemma 9. Its checks are among those of P3 and
P4, including several checks of different responses against one request.

## 5. What each guarantee of `transport-protocol.md` rests on

The Evidence section of `transport-protocol.md` lists, for each guarantee, the Lean theorems, Tamarin lemmas, Kani harnesses and tests behind it, and what none of them shows.

| Guarantee | In this statement | Status |
|---|---|---|
| Confidentiality | P4 step 3 and P6, with Result 2's argument | up to `W / 2^64`, from the zero-word refusal; rests on A1 to A3; unreviewed |
| Integrity, authenticity | P1, P3, P4 step 2 | Result 1 covers one check per pad within one session; the bound over all checks is machine-checked for a model (`proofs-lean.md`) and unreviewed |
| Order, replay | P4 step 2: a check accepts only the sender's pair on that material; the sequence number is inside the tagged bytes | unreviewed |
| Reflection, cross-session replay | a reflected or replayed message is checked against the other direction's or another session's material, with direction and session id inside the tagged bytes: a check counted in P4 | unreviewed |
| Truncation | the ideal channel ends with an authenticated close per direction | unreviewed |
| Downgrade | the profile is inside the authenticated hellos (P7); there is no negotiation | unreviewed |
| No pad reuse | assumption A3, not a consequence of the statement | evidence is the pool code, tests and a bounded TLA+ model |
| Past traffic after later state compromise | **not covered** | relies on erasure (known issue #5) |

## 6. What is taken from sources and what is new

Taken from sources whose theorems and proofs were read in full text: Results 1 and 2, Portmann's
proof technique, Definition 4 and the composition rules, Eqs. (4) and (5), the strongly-universal
property of a masked almost-XOR-universal hash, and Lemma 9. Written for this repository and **not
reviewed by anyone outside it**: P1's claim that this particular hash is almost-XOR-universal, the
per-case bounds of P3 and the bound in P4 step 2 (including several checks against one pad), all
three machine-checked in Lean for a model of one direction (`proofs-lean.md`); and, not
machine-checked, which key and pad each check uses, the step from a real adversary to that model,
combining the two directions, the zero-word term, P5, P6's extension of Result 2 to a channel that
can be cut, P7, and the mapping in section 5. The plan for the remaining machine checks is
`design-handshake-proof.md`.

## 7. Not claimed

* Anything after a restore (A1), with material that is not uniform and secret (A2), or with a
  position used twice (A3).
* Availability: the adversary can always cut a session or make resync necessary.
* That resync terminates or that two parties always get back into step (no liveness property).
* Secrecy of past traffic after the pools or memory are read.
* Side channels and timing (A5), and the traffic pattern: lengths, record boundaries and timing are
  visible.
* Public verifiability: the tags are symmetric (known issue #8).
* That the code matches the description above, beyond what the tests and the Kani harnesses of
  `proofs-kani.md` check; the parts of the code those harnesses leave out are listed there.

## 8. Review during development

One review of the first draft, made before merging and not independent of the project, found two errors
of substance. Both are fixed above.

| Finding | Fix |
|---|---|
| The pools never hand out an all-zero 8-byte word, so the material used is not uniform: the claimed bound and the "no error" of the one-time pad did not hold for the code | A2 states it; the term `W / 2^64` is added, shown to dominate, and shown to be a real leak, not an artefact (sections 1 and 4, P4 step 1) |
| The sketch composed per-session results, but a receiver can check against pads that the sender spends later in another session (after `abandon`, `into_endpoint`, or a failed record check) | The argument is now one bound over all checks of a lane (P3, P4); P5 no longer uses a composition step |
| Smaller: Theorem 8's condition, condition (i) of Definition 4, the reach of the TLA+ model in A3, the message types in P3 | Corrected |
