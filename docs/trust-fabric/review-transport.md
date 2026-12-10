# Trust Fabric: review package for the transport

Status: **Experimental, unaudited. Prepared for an independent review; no review has taken place.**
Known issue #3 (`known-issues.md`) stays open and Critical until one has. Nothing in this package
claims a result beyond what the documents it points to state.

This page is for an outside reviewer. It lists what is claimed, what to read and in which order, what
the claim assumes, every machine check with its command, what the checks do not show, and the places
where an argument is new and has not been read by anyone outside the project. It is Part A of the
outside review package: `review.md` gives the review target, the scope and how to report, and Part B,
`review-pad-consumption.md`, covers restores and synchronisation (#1 and #2).

## 1. The claim

Within five assumptions (section 3), the transport (`transport-protocol.md`) is claimed to build,
from a lane of four pools and a network the adversary controls, sessions in which both parties agree
on the session and the cursors, and in which each direction delivers in order, hides everything
except frame lengths and record boundaries, and can be cut by the adversary but not altered. The
claimed distance from that ideal against an adversary with unbounded computation is at most
`sum over every tag check of (n_c + 1) / 2^128` plus `W / 2^64`, where the second term comes from the
pools' refusal of all-zero 8-byte words and dominates (about `2^-51` per largest record). The exact
statement, the setting and the proof sketch are in `security-statement.md` (section 1 for the claim).
The evidence behind each guarantee is the table in `transport-protocol.md`, section "Evidence".

## 2. Documents, in reading order

1. `security-statement.md`: the claim, the assumptions A1 to A5, the sketch P1 to P8, section 5 (what
   each guarantee rests on), section 6 (what is new), section 7 (not claimed).
2. `transport-protocol.md`: the protocol, the guarantees table and the Evidence table.
3. `authentication.md`: the argument for the tag (the hash and the one-time keys).
4. `design-auth-slots.md`: the layout of an authentication slot (a key half and a pad half).
5. `design-peer-sync.md`, `design-catch-up.md`, `design-lanes.md`: how cursors are kept in step; the
   statement's position discipline (A3) depends on them.
6. `proofs-lean.md`: the machine-checked bound for one direction (sources in `formal/lean/`).
7. `proofs-tamarin.md`: the symbolic model of the protocol (sources in `formal/tamarin/`).
8. `proofs-kani.md`: the Kani harnesses on the encoders and offset arithmetic (sources in
   `crates/cybermesh-transport/src/session/kani_proofs.rs`).
9. `formal-model.md`: the bounded TLA+ model of cursors and resynchronisation (`formal/tla/`).
10. `known-issues.md`: the register; the issues in section 3 below.
11. `design-handshake-proof.md`: the plan this package belongs to, and which steps are done.
12. `literature-review.md`: what was read in the sources the statement uses.
13. `evidence-pad-consumption.md`: restores and synchronisation (issues #1 and #2): the supported
    scenarios, the refusals and the adversarial tests. Context for A1 and A3, not part of the claim;
    Part B (`review-pad-consumption.md`) is the review package for them.

## 3. Assumptions and the known issues they depend on

| # | Assumption | Known issue |
|---|---|---|
| A1 | No pool is restored to an earlier state | #1 (restore; open, Critical). Nothing is claimed after a restore. A1 is unchanged; the code now refuses unwitnessed pools at `Endpoint::new`, and what is tested for restores with an intact witness, and what remains, is in `evidence-pad-consumption.md` (not part of the claim) |
| A2 | Pool bytes are uniform, secret, known only to the two parties and independent across pools and batches, apart from the refusal of all-zero 8-byte words (paid for by `W / 2^64`) | #4 (provenance of the material) |
| A3 | Position discipline: the sender uses each position of its send pools at most once, in one role | built into the pools and cursors; checked by a bounded TLA+ model and by the Tamarin model in positions (`no_auth_reuse`, `no_enc_reuse`, `recv_matches_send`); keeping cursors in step is known issue #2, still open |
| A4 | `GF(2^128)` with `x^128 + x^7 + x^2 + x + 1` is a field and the code multiplies in it | the code is checked by tests only |
| A5 | No side channels | #7 |

Also relevant: #5 (erasure; matters only for past traffic after a later compromise, which is not
claimed) and #8 (the tags are symmetric, so there is no public verifiability).

## 4. Machine checks

Run each from the root of a checkout. Expected results are those stated in the documents; where a
document records no time, none is given here. A reviewer should run all of them on a fresh checkout and
report any difference.

| Check | Command | Expected result | Time |
|---|---|---|---|
| Lean proofs | `cd formal/lean && lake exe cache get && ./check.sh` | builds; `leanchecker` replays every declaration; statements, definitions and axioms equal `pins.expected`; every theorem depends only on `propext`, `Classical.choice`, `Quot.sound`; no `sorry`, `native_decide` or new axioms; exit status 0 | not recorded in the sources. `lake exe cache get` downloads several gigabytes. CI (`.github/workflows/lean.yml`) allows 60 minutes |
| Tamarin model | `cd formal/tamarin && ./check.sh` (after `gen/build.sh` if `gen/` changed; `Transport.oracle` needs `python3`) | every configuration in `expected.txt` gives the outcome listed there (the 21 base lemmas verified, the existence lemmas found, the restore and mutation attacks found where `expected.txt` says so); no wellformedness warning; exit status 0 | not recorded in the sources. Single runs that ended without a result took 17 to 46 minutes before running out of memory (the configurations the documents list as not found or inconclusive). CI (`.github/workflows/tamarin.yml`) allows 240 minutes |
| One Tamarin lemma | `cd formal/tamarin && tamarin-prover --prove=NAME -D=SWITCH Transport.spthy` | as in `expected.txt` | per lemma; see above |
| TLA+ model | `TLA2TOOLS=/path/to/tla2tools.jar formal/tla/run.sh` (all 49 configurations); `--fast` leaves out the four slowest, as CI does on pull requests | each configuration gives its expected result (`formal-model.md`); bounds: 3 slots per pool, 4 messages, one restore (some configurations use other bounds, listed there) | `--fast`: 918 s on a 14-core laptop, 51 minutes for 44 configurations on a hosted runner; the four slowest took 410 to 551 s each; not recorded for the whole run. One configuration at `MaxSends = 3` was stopped after about 5 hours (documented as not shown for larger bounds) |
| Kani harnesses | `cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup && cargo kani -p cybermesh-transport` | 16 successfully verified harnesses, 0 failures | one run on an Apple silicon laptop: 4 min 21 s, peak resident set 6.1 GB (`proofs-kani.md`, section 2); a runner needs memory of about 8 GB |
| Rust tests | `cargo test --workspace --all-features`; for the transport alone `cargo test -p cybermesh-transport -p cybermesh-entropy -p cybermesh-trust` | all tests pass | 268 s for the workspace on a 14-core laptop, measured when the package was prepared |

What a pass means: the Lean theorems follow from the Lean definitions; the Tamarin lemmas follow from
the symbolic model; TLC found no violation in a small bounded space; the tests pass in the cases they
run. None of these says the definitions match the Rust code or the protocol.

Step 4 (Kani) is merged; its result is in the table above. Step 5 (Aeneas, optional) was stopped:
the `mac` module does not translate unchanged, so it gives no evidence. A pass of Kani means the
assertions hold for the Rust code as Kani reads it, within the bounds of each harness.

## 5. Known gaps

Collected from the "what this does not show" sections; the originals are authoritative.

From `proofs-lean.md`, section 4:
* The Rust code computing `horner` is not mechanically linked (hand transcription).
* The field is abstract; the code's field and multiplication are A4; the instance maps into
  `GaloisField 2 128` with an arbitrary bijection.
* One direction only. Combining the two directions, treating the other direction's tags and the sync
  nonce as coins, and adding the bounds is an argument.
* A check of a pair the sender makes only later counts as genuine in the model; through the theorem
  the bound becomes `q (n + 2) / |F|`.
* Three steps stay prose: that the real adversary's probability of a forgery equals that of the event
  along the all-refused path (P4 step 2), the zero-word step (P4 step 1), and the simulation step with
  confidentiality (P4 step 3, P6). Agreement on the handshake (P7) is not modelled at all.
* The adversary is deterministic in the model; a randomised one is not formalised. Encryption pads are
  not in the model. One `n` covers all checks.
* That the model matches the protocol is an argument, not a theorem.

From `proofs-tamarin.md`, sections 2 to 5:
* Perfect tags and a symbolic model; nothing probabilistic.
* The correspondence with `session.rs` and `resync.rs` was written by hand, and nothing checks it when
  the code changes.
* `reach_resync_heals` was **not found** (out of memory after 17 minutes). The rules that follow a sync
  response that is ahead, burn a cursor that is ahead or behind, follow an encryption cursor alone,
  `into_endpoint`, reopening and moving a cursor forward unused are not shown to fire, so the lemmas
  are not shown to say anything about them.
* `restore_both_reuse_pad` was **not found** (out of memory); the attack is real in the code and in the
  TLA+ model.
* `MUT_NO_TRANSCRIPT` and `MUT_NO_SEQ` are **inconclusive**; `MUT_NO_DIR` finds no attack (the direction
  byte is a second protection in the model).
* The traces found start from synced endpoints; that the same steps follow the start-up exchange in the
  code is an argument.
* No liveness; no protection against a restore.

From `proofs-kani.md`, section 5:
* Bounded: tagged-message harnesses fix part lengths (36 and 52 bytes; a record frame of 0 to 16 bytes;
  suffixes of 0 to 8 bytes); larger frames and the loop of `burn_to` beyond three maximal reservations
  rest on argument.
* The call sites that build the tagged parts, the frame body encoder and decoder, `open_inner`'s length
  checks, the finished message built inline, and the `OffsetFault` mapping have no harness.
* `Pool::reserve`, `peek_slot`, `discard_rest` are not modelled; `burn_to` is checked as a plan.
  `Pool::burn_slots_to`, the resync response parser and the resync planner's copy of the
  unreservable-gap rule have no harness.
* Nothing about cryptography; that the Tamarin model's messages match the encodings is not checked.
* Dependence on Kani, CBMC and the compiler front end being correct.

From `formal-model.md`: a small bounded space (3 slots, 4 messages, one restore); larger bounds were not
run; the model has no roles or byte offsets and does not model the transcript binding, record
encryption or the tag.

From `security-statement.md`, section 7: nothing after a restore (A1), with non-uniform material (A2)
or with a position used twice (A3); no availability, no termination of resync, no secrecy of past
traffic after the pools are read; no side channels (A5) and no hiding of the traffic pattern; no public
verifiability (#8); and no claim that the code matches the description, beyond what tests check.

From `authentication.md` and `design-auth-slots.md`: written arguments, not reviewed.

## 6. Questions for the reviewer

`security-statement.md`, section 6, marks as written for this repository and not reviewed outside it:
P1's claim that this hash is almost-XOR-universal, the per-case bounds of P3, the bound in P4 step 2,
which key and pad each check uses, the step from a real adversary to the Lean model, combining the two
directions, the zero-word term, P5, P6's extension of Result 2, P7 and the mapping in section 5. The
questions follow from that list.

1. P1: is `h_r` almost-XOR-universal as claimed, for this hash (length block, no constant term,
   zero-padded last block)? Is `Encoding.card_hash_sub_eq_le` the right statement of it?
2. P3: are the per-case bounds right for every message type, and is the choice of key half and pad half
   for each check (hellos and sync responses against the slot they name; finished messages and records
   against the slot at the receiver's cursor) the one the code makes?
3. P4 step 2: is the bound over all checks of a lane sound, including several checks against one pad
   and checks against pads the sender spends later in another session? Is the Lean model
   (`prob_forged_le`, one direction) a faithful reduction of it, and does the step from a real adversary
   to the model ("identical until the bad event") hold?
4. Combining the two directions: is treating the other direction's tags as part of the adversary's
   coins, and adding the two bounds, valid when each direction's messages depend on the other's tags?
5. The zero-word term `W / 2^64` (P4 step 1): is the argument that it is the right term, and a real
   leak and not an artefact, correct?
6. P6: is the extension of Result 2 to a channel that can be cut correct, and is the confidentiality
   argument right given that the encryption cursors agree (P7)?
7. P7: does agreement on the handshake follow from the tagged hellos, given the two inconclusive
   mutation runs (`MUT_NO_TRANSCRIPT`, `MUT_NO_SEQ`)? Is there an attack the symbolic model cannot
   express because tags are perfect?
8. P5 and P8: ending and abandoning a session, a handshake step that fails (which hands the endpoint
   back unsynced, in a `HandshakeError`), and sync responses tagged with a whole slot: are all their
   checks among those counted in P4?
9. The mapping in `security-statement.md` section 5 and the Evidence table in `transport-protocol.md`:
   does any row claim more than its evidence shows?
10. Does the Tamarin model (`proofs-tamarin.md`, section 4, lists where it differs from the code) omit
    any behaviour of `session.rs` and `resync.rs` that would break a lemma?
11. Are the Lean definitions faithful to `hash_with` in `crates/cybermesh-trust/src/mac.rs`?
12. A1 and A3: is the position discipline in the pool code and cursors (`design-peer-sync.md`,
    `design-catch-up.md`) enough for the statement, given the open known issues #1 and #2?

## 7. Tool versions

| Tool | Version | Source |
|---|---|---|
| Lean | `leanprover/lean4:v4.36.0` | `formal/lean/lean-toolchain` |
| Mathlib | `v4.36.0` | `formal/lean/lakefile.toml` |
| Tamarin prover | 1.12.0 | `proofs-tamarin.md` |
| Maude | 3.5.1 | `proofs-tamarin.md` |
| TLC | 2.19, from the tlaplus v1.7.4 release (`tla2tools.jar`; its SHA-256 `936a2620…` was not compared with an upstream value) | `formal-model.md` |
| Rust | channel `1.98.1`, minimum supported `1.88`, edition 2024 | `rust-toolchain.toml`, `Cargo.toml` |
| Kani | 0.68.0 (CBMC 6.11.0) | `proofs-kani.md` |
| Aeneas | not used: step 5 stopped, the `mac` module does not translate unchanged | `design-handshake-proof.md`, step 5 |
| Python 3 | needed by `formal/tamarin/Transport.oracle` | `proofs-tamarin.md` |
| Java | needed by TLC; version not recorded | `formal-model.md` |
