# Trust Fabric: Kani harnesses for the transport encoders and offset arithmetic

Status: **machine-checked, unreviewed. Experimental, unaudited.** Step 4 of
`design-handshake-proof.md`. The harnesses are in
`crates/cybermesh-transport/src/session/kani_proofs.rs`, compiled only under `cargo kani` (Kani
0.68.0, CBMC 6.11.0), and were written against `session.rs` and `resync.rs` as of commit `2e60664`
plus the small refactor of section 3. A workflow runs them (`.github/workflows/kani.yml`) when the
transport crate, the crates whose constants it uses or the workspace manifests change. It passed in
CI on the pull request that added it (#97): the Kani bundle matched its pinned SHA-256 and all 16
harnesses verified. Kani is a bounded model checker: a harness holds for every input within the
bounds of its section 2 and says nothing outside them. Machine-checked means the assertions hold for
the Rust code as Kani reads it. It does not mean the encodings are the right ones for the protocol,
or that the proofs of `proofs-lean.md` and the model of `proofs-tamarin.md` rest on the properties
shown here only. Known issue #3 stays open.

## 1. What is shown

Decision D4 of the design: a tag covers byte strings, including the peer's complete hello, with no
hash. That is sound only if a tagged byte string cannot be read as two different messages
(`security-statement.md`, P7). Three properties give that, and one more concerns the arithmetic that
keeps slots whole.

* **Injective encodings.** Equal encodings come from equal fields, for the hello body, the record
  header, the sync response body, and for the tagged messages built from fixed-length parts (the
  responder's hello message, the finished message, the record message). For the hello and the record
  header the reader is also checked: it returns the fields that were written, and every byte string
  it accepts is the encoding of the fields it returns.
* **Domain strings.** No domain string is a prefix of another or equal to another. A tagged hello,
  finished, record and sync message are never equal, whatever bytes follow the domain.
* **Offset arithmetic.** `check_offsets` (the checks a receiver makes before following a hello) and
  `burn_to` (burning a pool forward to a target) cannot overflow, underflow or leave a slot or word
  boundary, for any `u64`.

## 2. The harnesses

Times are from one run on an Apple silicon laptop: all 16 harnesses in one
`cargo kani -p cybermesh-transport` run, 16 verified and 0 failed, took 4 min 21 s (260.8 s wall
clock), with a peak resident set of 6.1 GB; an earlier full run of the previous version of the
harnesses peaked at about 7.9 GB, so a CI runner needs memory of that order. Every harness has unwinding assertions on (Kani's default), so a loop bound
that is too small fails the harness rather than passing it.

| Harness | Property | Bounds | Result, time |
|---|---|---|---|
| `domains_prefix_free` | no domain string of the four is a prefix of another | the four constants | verified, under 1 s |
| `tagged_types_disjoint` | `tagged` of a hello, finished, record and sync message never equal across types | suffix of 0 to 8 symbolic bytes on each side, unwind 120 | verified, 110 s |
| `hello_body_injective_and_parses_back` | hello body injective in role, session id, both cursors; `parse_hello` returns what was encoded | all `u64` cursors, all 16-byte session ids, both roles, all tags; unwind 40 | verified, 8 s |
| `parse_hello_accepts_only_encodings` | every 52-byte string `parse_hello` accepts has body equal to the encoding of the parsed fields, and its tag bytes | all 52-byte strings, both roles; unwind 60 | verified, 8 s |
| `hello_messages_injective` | the initiator's and the responder's tagged hello messages are injective in their parts; the two are never equal | fixed part lengths (36 and 52 bytes), all contents; unwind 120 | verified, 40 s |
| `finished_message_injective` | the finished message is injective in the ordered pair of complete hellos | two 52-byte hellos, all contents; unwind 200 | verified, 24 s |
| `record_header_injective_and_parses_back` | record header injective in session id, direction, sequence number, frame length; reader returns what was written | all values; unwind 40 | verified, 3 s |
| `record_header_reads_only_encodings` | every 30-byte header with the right version is the encoding of the fields read from it | all 30-byte strings; unwind 40 | verified, 3 s |
| `record_message_injective` | two signed records (header, then a frame) with equal tagged messages are equal: the tagged message is one part over the whole record and the header has a fixed length | frame of 0 to 16 bytes, all headers; unwind 80 | verified, 37 s |
| `frame_len_arithmetic` | the frame length for a payload is a whole number of words, holds type, length and data, is under one word more than needed, is at most `MAX_FRAME`, and fits the header's `u32` | every payload length up to `MAX_RECORD_DATA` | verified, under 1 s |
| `sync_body_injective` | sync response body injective in role, nonce and four cursors; the version byte and the fields sit at the offsets `resync` reads | all values; unwind 80 | verified, 7 s |
| `check_offsets_accepts_only_in_bounds` | `offsets_aligned` and `offsets_fault`: no panic or overflow for any `u64`; an accepted pair is on boundaries, not behind this side, and the authentication slot lies whole inside the pool with no overflow in its end offset; the converse (aligned, not behind and in bounds is accepted); a `Behind` fault on the authentication offset names the authentication pool | all six `u64` inputs, no bound | verified, under 1 s |
| `check_offsets_gaps_aligned` | assuming `offsets_aligned` and `offsets_fault` accept and this side's cursors are on `AUTH_SLOT_LEN` and `WORD_LEN` boundaries: `a - ra` and `e - re` do not underflow and are whole slots and words | all six `u64` inputs | verified, under 1 s |
| `burn_chunk_step` | for any gap that is neither zero nor too small to reserve, the next reservation of `burn_to` is between `MIN_RESERVATION` and `MAX_RESERVATION`, at most the gap, leaves nothing too small to reserve, and keeps word alignment | all `u64` gaps, no bound | verified, under 1 s |
| `burn_aligned_gap_is_reservable` | with cursor and target on word boundaries the gap is never too small to reserve, so the end-of-pool discard is reached only off a boundary | all `u64` | verified, under 1 s |
| `burn_loop_covers_gap` | `burn_plan`, the loop `burn_to` runs, with the pool replaced by a counting callback: ends in at most five steps having asked for exactly the gap, every request is reservable and (for a word-aligned gap) whole words, and no step leaves an unreservable remainder | gaps up to `3 * MAX_RESERVATION + 64`, unwind 7 | verified, 3 s |

The step lemma `burn_chunk_step` holds for every `u64` gap. Together with the fact that each step
lowers the gap (`chunk` is at least `MIN_RESERVATION`), it gives termination and exact coverage of
the loop of `burn_to` for any gap by induction; that induction is an argument here, and
`burn_loop_covers_gap` is the bounded check that agrees with it.

## 3. The refactor

Where the logic was entangled with pool I/O, small pure functions were extracted and the production
code calls them: `hello_body` returns a fixed array, `rec_header`, `parse_rec_header` and
`frame_len_for` for the record, `sync_body` in `resync.rs`, `offsets_aligned` and `offsets_fault`
for `check_offsets`, and `unreservable_gap`, `burn_chunk` and `burn_plan` (the loop, which takes a reserve callback; `burn_to` passes the pool's `reserve`) for `burn_to`. In `sync_response` the nonce is now read from the request before the slot is reserved, so that conversion cannot spend a slot. The order of checks and
the errors returned are unchanged; the existing tests pass unchanged. The workspace lint
configuration now declares `cfg(kani)` as a known cfg.

## 4. Mutation checks

A harness that cannot fail proves nothing. Each property was checked by making a deliberate local
change to the code and confirming that the harness then fails; every change was reverted. Every
harness has at least one change in the table that makes it fail. The first thirteen rows were made
on an earlier version of the harnesses; the last four, and the `burn_chunk` row for
`burn_loop_covers_gap` and `burn_chunk_step`, were run on the final version.

| Change | Harness that fails |
|---|---|
| `hello_body` writes zeros for `enc_start` | `hello_body_injective_and_parses_back` |
| `DOM_RECORD` made to begin with `DOM_HELLO` | `domains_prefix_free`, `tagged_types_disjoint` |
| `rec_header` writes zeros for the sequence number | `record_header_injective_and_parses_back` |
| `sync_body` leaves out the last cursor | `sync_body_injective` |
| `tagged` ignores every part after the first (no transcript binding) | `finished_message_injective`, `hello_messages_injective` |
| `frame_len_for` does not round up to whole words | `frame_len_arithmetic` |
| `offsets_fault` adds the slot length with `wrapping_add` instead of `checked_add` | `check_offsets_accepts_only_in_bounds` |
| `offsets_fault` does not refuse an offset behind this side | `check_offsets_accepts_only_in_bounds` |
| `offsets_aligned` ignores the encryption offset | `check_offsets_accepts_only_in_bounds` |
| `burn_chunk` does not avoid a too-small remainder | `burn_chunk_step`, `burn_loop_covers_gap` |
| `burn_chunk` has no cap at `MAX_RESERVATION` | `burn_chunk_step` |
| `unreservable_gap` covers 1 to 3 bytes instead of 1 to 7 | `burn_chunk_step` |
| `parse_hello` drops the role check | `parse_hello_accepts_only_encodings` |
| `parse_rec_header` reads the direction from byte 16 instead of 17 | `record_header_reads_only_encodings`, `record_header_injective_and_parses_back` |
| `tagged` drops the last byte of the message | `record_message_injective` |
| `unreservable_gap` covers 1 to 8 bytes instead of 1 to 7 | `burn_aligned_gap_is_reservable` |
| `offsets_fault` does not refuse an offset behind this side | `check_offsets_gaps_aligned` (as well as `check_offsets_accepts_only_in_bounds`) |

The first version of `burn_loop_covers_gap` passed with the change to `burn_chunk` that drops the
remainder rule in place, because it did not check the remainder after each step; the assertion was added and the harness then failed on
that change.

## 5. What this does not show

* **Bounded, not unbounded.** The tagged-message harnesses fix the part lengths to the real ones
  (36 and 52 bytes) or, for the record, a frame of at most 16 bytes and suffixes of at most 8 bytes.
  Frames up to `MAX_FRAME` and suffixes of any length are covered by argument, not by Kani: the
  domain is a fixed prefix, the tagged message is one part over the whole signed record, and the
  header has a fixed length. The loop of `burn_to` is checked up to
  three maximal reservations; longer gaps rest on the step lemma and induction.
* **Not the whole of the code.** `tagged` is checked through its use with fixed-length parts. The
  call sites that build the parts (that the stored hellos have exactly `HELLO_LEN` bytes, that the
  record's frame has `frame_len` bytes) are not themselves harnessed; `parse_hello` enforces the
  length for hellos, and `open_inner` checks the record length against the header; neither check
  is harnessed.
* **Pool behaviour.** `Pool::stats`, `reserve`, `peek_slot` and `discard_rest` are not modelled. The
  harnesses assume nothing about them beyond what the signatures give: the offset checks take plain
  numbers, and `burn_to` is checked as a plan (`burn_plan` with a callback), not against a pool. That every reservation of a
  planned size succeeds, and that the pool's cursors stay on slot and word boundaries, is argued
  elsewhere (`design-auth-slots.md`, `design-erased-words.md`) and tested, not checked here.
  `check_offsets_gaps_aligned` assumes this side's cursors are on boundaries.
* **Cryptography.** Nothing here concerns tags, keys or pads; see `proofs-lean.md`.
* **The protocol.** Injective encodings are one input to the agreement properties of
  `proofs-tamarin.md`, which models messages symbolically. This document does not check that the
  model's messages correspond to the encodings.
* **Other code.** `charge_catch_up`, `follow_hello` and the encoders of the other crates have no
  harness. Also without a harness:
  * `Pool::burn_slots_to`, the slot-boundary burn on the catch-up and resync paths; `burn_to`
    handles unslotted pools only.
  * The resync response parser and its alignment checks (`resync.rs`, in `resync`).
  * The resync planner's inline copy of the unreservable-gap rule (`resync.rs`, in `resync`),
    which does not call `unreservable_gap`; the harnesses check the function in `session.rs`, not
    that copy.
  * The frame body encoder in `seal_frame` and its decoder `frame_contents`; only the frame length
    (`frame_len_for`) is checked.
  * The receiver's frame-length acceptance in `open_inner`.
  * The finished wire message built and parsed inline in the two `finish` functions.
  * The mapping from `OffsetFault` to `TransportError` in `check_offsets`.
* **Kani itself.** Results depend on Kani, CBMC and the Rust compiler front end it uses being
  correct.

## 6. Running it

```sh
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup          # downloads Kani's toolchain
cargo kani -p cybermesh-transport
```

One harness: `cargo kani -p cybermesh-transport --harness hello_body_injective_and_parses_back`.
After a change to an encoder, run all of them; a failing harness prints the assertion and a
counterexample trace (add `--concrete-playback=print` for a runnable test).
