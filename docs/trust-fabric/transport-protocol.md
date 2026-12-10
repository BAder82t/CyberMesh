# Trust Fabric: transport protocol

Status: experimental, unaudited. Implemented in `crates/cybermesh-transport`. Inspired by the
shape of TLS 1.3 (now specified by RFC 9846, which obsoletes RFC 8446; the key schedule uses HKDF
and authentication uses a signature and a MAC, so TLS 1.3 is computational throughout);
**not TLS and not wire-compatible with it**. The existing CyberMesh libp2p
transport (Noise, computational) may carry these messages, but its protection is never counted
towards the guarantees here.

## Profiles

`SecurityProfile` names `Standard`, `PostQuantum` and `InformationTheoretic`. Only the last is
implemented. There is no negotiation: asking for another profile fails with
`ProfileUnsupported`, and a peer announcing another profile in its hello is refused as a
`Downgrade` before anything else is looked at. This crate uses no cipher, hash, KDF or
public-key primitive.

## Model and assumptions

* Each pair of parties holds four pools of shared secret material, identical on both sides:
  encryption and authentication (purpose `SlottedAuthentication`) for each direction (`cybermesh-entropy`; provenance must be
  provisioned or QKD, local randomness is refused; the four pools must be distinct).
* A sender consumes its direction's pools, the receiver its copy of the same pools, in the same
  order. Sessions run over a reliable, in-order byte transport that delivers every record.
* The material is uniform, secret, known only to the two parties, and erased when spent.

## Messages

```text
Hello    'H' ver profile role session_id[16] auth_start[8] enc_start[8] tag[16]
Finished 'F' ver session_id[16] tag[16]
Record   ver session_id[16] dir seq[8] ctlen[4] ciphertext tag[16]
Frame    type[1] len[4] data zero-padding        (a multiple of 8 bytes, at least 8, encrypted whole)
```

Each direction's authentication stream is used in **32-byte slots**, a key half then a pad half
(`design-auth-slots.md`): one slot for the hello (the session hash key and the hello's pad),
(initiator only) one for the finished message, then one per record, of which only the pad half is
used. The encryption stream is one pad per record, as long as its frame. Tags are Wegman-Carter
(`authentication.md`).

## State machine

```text
Initiator: start -> [send Hello] -> finish(Responder Hello) -> [send Finished] -> Session
Responder: accept(Initiator Hello) -> [send Hello] -> finish(Finished) -> Session
Session:   Open -- any failure --> Terminated        close() / peer close: per direction
Initiator, Responder: abandon() -> Endpoint          no answer came: the pools back, still synced
```

1. `I -> R: Hello`, tagged over its header. `auth_start` and `enc_start` are I's pool cursors.
2. R checks those cursors against its own copies **before reading any material**: cursors behind
   its own (`OutOfStep`: a replay, or a restored peer), off a slot or word boundary (`Malformed`) or
   beyond its material (`ResyncExceedsPool`) are refused. It verifies the tag against the slot I's
   cursor names, without spending it, and if I is ahead it follows I within its catch-up bounds
   (next sections). Then `R -> I: Hello`, tagged over R's header **and I's complete hello**.
3. I checks R's cursors the same way, verifies R's hello, then `I -> R: Finished`, tagged over
   **both complete hellos**. R verifies it.

Each side thereby proves it saw the other's hello unchanged: transcript binding without a hash.
The profile, role, session id and cursors are inside authenticated bytes.

## Records

Encrypt-then-MAC. The frame (`type`, length, data, zero padding) is XORed with a fresh pad of
the same length; the tag covers a domain string, the header (version, session id, direction,
sequence number, length) and the ciphertext. The receiver reads the authentication pad **without
spending it**, verifies, and only then spends the authentication pad and the encryption pad; hellos and
the finished message are checked the same way. A message that does not verify therefore costs the
receiver nothing and cannot move it past its peer (`authentication.md` on repeated attempts). Types are data and close. Maximum data per
record is 65,536 bytes. A frame is padded to a multiple of 8 bytes, at least 8, because the encryption
pools are spent in whole words (`design-erased-words.md`); a receiver refuses any other frame length
before anything is spent. The record and handshake version is 3.

## Guarantees (in the model)

| Property | How |
|---|---|
| Confidentiality | ciphertext = frame XOR a fresh uniform pad used once; independent of the plaintext except its length. Length is the permitted leakage |
| Integrity, authenticity | forgery probability at most `(blocks+1)/2^128` per attempt, against unbounded computation; the first failure ends the session; it spends nothing, so the bound counts all failed attempts (`authentication.md`). Kani: frames up to `MAX_FRAME` and longer suffixes are covered by argument, not checked; call sites that build the parts and the frame body encoder and decoder have no harness (`proofs-kani.md`, section 5) |
| Order, replay | strictly increasing sequence number inside the authenticated bytes; a repeat, gap or reorder ends the session. Kani: the record header only; the receiver's frame-length acceptance in `open_inner` has no harness |
| Reflection, cross-session replay | direction and session id inside the authenticated bytes. Kani: the record header only; nothing about which pad a check uses |
| Truncation | an authenticated close record per direction; a stream that stops without one is not a clean close |
| Downgrade | no negotiation; another announced profile is refused first. Kani: frames up to `MAX_FRAME` and longer suffixes are covered by argument, not checked; call sites that build the parts and the frame body encoder and decoder have no harness (`proofs-kani.md`, section 5) |
| No pad reuse | pools advance durably before bytes are used; `Reservation` is consumed by use; a crash burns material. Kani: `Pool::reserve`, `peek_slot`, `discard_rest` are not modelled, so that every planned reservation succeeds and cursors stay on boundaries is argued and tested, not checked; `Pool::burn_slots_to` (slotted pools), the resync response parser and the resync planner's inline copy of the unreservable-gap rule have no harness |
| Past traffic after later state compromise | spent pad bytes are erased (relies on the erasure holding) |

The statement these rows rest on, its assumptions and a proof sketch that builds on published
theorems where it can are in `security-statement.md`; parts of the sketch are new and unreviewed.

## Evidence

What stands behind each row of the table above. Experimental, unaudited; no row has been reviewed
by anyone outside the project, and known issue #3 stays open. The Statement column uses the items of
`security-statement.md` (P1 to P8 for the argument, A1 to A5 for the assumptions; section 5 there
gives the status of each row). Lean theorems are in `proofs-lean.md`, Tamarin lemmas in
`proofs-tamarin.md`. The Kani / Aeneas column is for steps 4 and 5 of `design-handshake-proof.md`.
Tests are Rust functions: a test shows only the cases it runs. A Tamarin lemma holds for a symbolic
model with perfect tags and says nothing about probability. The Lean bound is for a model of one
direction. Nothing in a row links the Rust code to the model except tests and a hand comparison.
Paths of the tests: those named `session::` are in `crates/cybermesh-transport/src/session/`
(`tests.rs`, `slot_tests.rs`, `verify_first_tests.rs`), `resync::` in
`crates/cybermesh-transport/src/resync/`, `mac::` in `crates/cybermesh-trust/src/mac/tests.rs`,
`pool::` in `crates/cybermesh-entropy/src/` (`tests.rs`, `word_tests.rs`, `replenish_tests.rs`).

| Guarantee | Statement | Lean | Tamarin | Kani / Aeneas | Tests | Not shown by any of these |
|---|---|---|---|---|---|---|
| Confidentiality | P4 step 3, P6; A1 to A3 | none for confidentiality: `Sender.tagsEquiv` covers tags made with authentication pads only; encryption pads are not in the model | `no_enc_reuse`, `enc_lockstep`, `data_secret` (weak: no rule gives the adversary what a reused pad would leak, so it holds even where a segment is reused); the one-time-pad step is argued in `security-statement.md`, not checked | none; step 5: not translated unchanged, no evidence | `session::ciphertext_is_the_plaintext_xor_the_pool_bytes_and_each_byte_is_spent_once` (one fixed case: ciphertext equals frame XOR the pool bytes, a second record differs, cursors move by the bytes used); `session::every_record_spends_whole_words_of_encryption_pad` (frame sizes 0 to 24 bytes) | Any indistinguishability bound: P4 step 3 and P6 are prose. The bound has a real `W / 2^64` term from the zero-word refusal (A2, `security-statement.md` section 1), which no artefact removes. Uniformity of the pool material (A2, known issue #4). Tests do not show uniformity or independence of the ciphertext from the plaintext |
| Integrity, authenticity | P1, P3, P4 step 2; A2, A4 | `eval_hashPoly`, `card_hash_sub_eq_le`, `Encoding.card_hash_sub_eq_le`, `Encoding.card_hash_eq_le`, `Sender.tagsEquiv`, `card_forged_mul_le`, `prob_forged_le`, `prob_forged_le_GF128`, `noLen_collides`, `card_hash_nil` | `record_agreement`, `record_once`, `resp_hello_genuine`, `resp_hello_once`, `init_agreement`, `resp_agreement` (symbolic, perfect tags); validation: attack found for `MUT_CT_UNTAGGED` (`mut_ct_untagged_attack`) | `domains_prefix_free`, `tagged_types_disjoint`, `hello_body_injective_and_parses_back`, `parse_hello_accepts_only_encodings`, `hello_messages_injective`, `finished_message_injective`, `record_header_injective_and_parses_back`, `record_header_reads_only_encodings`, `record_message_injective`, `sync_body_injective` (encodings and tagged messages are injective, domain strings prefix-free; Kani, bounded: the tagged-message harnesses fix the part lengths to 36 and 52 bytes, a record frame to 0 to 16 bytes and suffixes to 0 to 8 bytes; nothing about tags or keys); step 5: not translated unchanged, no evidence | `session::any_change_to_a_record_ends_the_session` (nine alterations of one record, each refused, and the session is over afterwards); `session::the_handshake_refuses_downgrades_forgeries_and_out_of_step_pools` (tampered hello and finished message); `session::every_message_takes_one_slot_and_pads_come_from_pad_halves_only` (each tag equals a reference computation from the named slot halves); `mac::forgery_bound_is_what_the_docs_say`; `mac::almost_xor_universal_bound_holds_exhaustively_over_a_small_field` (GF(2^8), messages of up to 3 blocks over five symbols, not GF(2^128)) | That the Rust code computes `horner` (transcribed by hand from `hash_with`; Aeneas, step 5, is the mechanical link and is not done). The field and its multiplication (A4: the Lean instance uses an arbitrary bijection, not the code's polynomial basis). Both directions together, pairs the sender makes later (the bound through the theorem is `q (n + 2) / \|F\|`), the step from a real adversary to the model (P4 step 2), a randomised adversary, one `n` for all checks. Tamarin: any probability. Tests: only their cases |
| Order, replay | P4 step 2 | none: the sequence number is not in the Lean model | `record_agreement`, `record_once`, `base_once`; `MUT_NO_SEQ` is **inconclusive** (no attack found, `record_agreement` neither proved nor refuted in 36 minutes), so the lemmas do not show that the sequence number adds protection beyond the pad at the receiver's cursor | `record_header_injective_and_parses_back`, `record_header_reads_only_encodings` (the header is injective in the sequence number and the other fields, all values; Kani); step 5: not translated unchanged, no evidence | `session::replay_reorder_reflection_and_cross_session_replay_are_refused` (replay and reorder cases); `session::any_change_to_a_record_ends_the_session` (the sequence-field alteration) | Liveness. Whether the sequence number is needed on top of the pad cursor (the mutation is inconclusive). Probabilistic order and replay bounds: the Lean model has no sequence number |
| Reflection, cross-session replay | P4 step 2 (checks counted in P4) | none | `record_agreement`, `record_once`; `MUT_NO_DIR`: no attack, all 21 lemmas still hold, because each direction has its own key and pool, so in this model the direction byte is a second protection and the lemmas do not show it is needed | `record_header_injective_and_parses_back`, `record_header_reads_only_encodings` (the header is injective in session id and direction, all values; Kani); step 5: not translated unchanged, no evidence | `session::replay_reorder_reflection_and_cross_session_replay_are_refused` (an initiator's own record fed back, and a record of one session fed to another on the same pools); `session::any_change_to_a_record_ends_the_session` (session-id and direction alterations) | Probability bounds for these cases beyond the generic check count of P4. Tests cover the cases written in them |
| Truncation | P5; the ideal channel ends with an authenticated close per direction | none | `record_agreement` (a close record is accepted only as the sender's close record with that sequence number; no lemma of its own); `reach_close` (a close record can be received, `TRIM_RECORDS`); `MUT_CT_UNTAGGED` covers close records | none; step 5: not translated unchanged, no evidence | `session::close_is_authenticated_and_final` (close, half close, no use after close) | That a stream that stops without a close is detected as truncation: the guarantee is only that it is not a clean close. Availability: the adversary can always cut a session (`security-statement.md` section 7) |
| Downgrade | P7; no negotiation | none: P7 is not modelled in Lean | `init_agreement`, `resp_agreement`, `resp_hello_genuine`, `resp_hello_once`, `base_once` (the profile is a field of both hellos; no lemma of its own); validation: `MUT_NO_BINDING` attack found (`mut_no_binding_attack`); `MUT_NO_TRANSCRIPT` **inconclusive** (the session id inside both hellos may carry the agreement alone; not shown) | `domains_prefix_free`, `tagged_types_disjoint`, `hello_body_injective_and_parses_back`, `parse_hello_accepts_only_encodings`, `hello_messages_injective`, `finished_message_injective` (support P7 and D4: a tagged byte string reads as one message; Kani, bounded as in the Integrity row); step 5: not translated unchanged, no evidence | `session::the_handshake_refuses_downgrades_forgeries_and_out_of_step_pools` (another announced profile refused first, `Downgrade`); `session::only_the_information_theoretic_profile_and_suitable_pools_are_accepted` | A probability bound for P7 (prose only). That a lane named by its seeds pairs with this responder: it follows from how lanes are made, not from a lemma. That the encoders decode uniquely (D4): step 4. Tests cover the profiles they try |
| No pad reuse | A3, not a consequence of the statement; evidence is the pool code, tests, a bounded TLA+ model and the Tamarin model | none | `no_auth_reuse`, `no_enc_reuse`, `recv_matches_send` (positions, not bytes; unbounded sessions; no restore); validation: `restore_lost_hello_reuses_slot` found, `restore_both_reuse_pad` **not found** (Tamarin ran out of memory; the attack is real in the code) | `check_offsets_accepts_only_in_bounds`, `check_offsets_gaps_aligned` (the pre-follow offset checks, all `u64`, no overflow or underflow, accepted pairs on slot and word boundaries; the second assumes this side's cursors are on boundaries); `burn_chunk_step`, `burn_aligned_gap_is_reservable` (all `u64` gaps), `burn_loop_covers_gap` (gaps up to `3 * MAX_RESERVATION + 64`; longer gaps rest on the step lemma and induction); Kani, arithmetic on plain numbers, not the pool; step 5: not translated unchanged, no evidence | `pool::a_crash_after_the_cursor_burns_material_and_never_reissues_it` (a crash after the cursor write: the next reservation starts after the burned bytes); `pool::random_crashes_and_retries_never_issue_a_byte_twice`; `pool::a_region_with_any_erased_word_is_refused_and_stays_spent` (the zero-word refusal behind A2); `session::exhaustion_leaves_everything_untouched_and_replenishing_resumes`; `session::a_forged_initiator_hello_spends_nothing_on_the_responder` (twenty forged hellos leave the responder's cursors at zero); `session::a_forged_responder_hello_spends_nothing_of_the_initiators_receive_pools`; `resync::restoring_both_parties_is_not_detected_and_reuses_the_pad` (shows the failure when A1 is violated: the guarantee does not hold after a restore) | Any restore (A1, known issue #1, still Critical). The TLA+ model is bounded (3 slots, 4 messages, one restore) and has no roles or byte offsets (`formal-model.md`). The Tamarin model works in positions, not bytes. The bytes of the real pool files and the file system under a crash: tests only, in the cases written |
| Past traffic after later state compromise | not covered; relies on erasure (known issue #5) | none | none | none; step 5: not translated unchanged, no evidence | `resync::burned_bytes_are_erased_on_disk_and_never_issued` (after a resync, the burned region of the pool file is zero on one file system) | Everything: the statement does not claim it. Erasure on real storage (flash, snapshots, backups) is known issue #5 |
## Failure behaviour

* **Fail closed.** Any authentication, order, session, malformed or entropy failure ends the
  session; later calls return `Terminated`. Nothing falls back to another profile.
* **Exhaustion** (`KeyExhausted`) is checked on both pools before anything is spent, so it
  leaves the session and the pools untouched. Both parties append the same new batch at
  the same offset through the session (`Session::replenish`, which calls `Pool::replenish` on the
  pool the endpoint holds; the receiving side of a direction first; `design-replenish.md`) and
  continue. This works with witnessed pools too, whose only handle the session holds. If a pool fails between the two reservations, the session
  ends because the pair would be desynchronised.
* **Crash.** Session state (sequence numbers, keys in memory) is lost. The pools survive and
  are never reissued. A restarted endpoint resyncs before its next handshake (the start-up rule).

## Catching up from the hello

A lost record, a lost handshake message, or a sync response the peer never applied leaves the
**sender** ahead of the receiver's copy of its pools, never behind (verify before consuming). The
sender's hello names its cursors inside authenticated bytes, so the receiver follows it
(`design-catch-up.md`): once the hello has verified against the slot it names, the receiver burns its
copies of the sender's two pools forward to those cursors and spends the hello's slot. Both hellos are
followed, so one handshake heals both directions. Records are not: a lost record still ends the
session.

Following needs all four pools **witnessed**. `Endpoint::new` refuses unwitnessed pools altogether
(`Unwitnessed`): a restore of such a pool cannot be detected (`known-issues.md` #1,
`evidence-pad-consumption.md`). A receiver cannot tell a loss on the wire from a rollback of its own
pools: an unwitnessed one rolled back under a live endpoint would follow the next hello and answer with
send material it has already used. A witnessed pool notices such a rollback and closes the gate first
(`NotSynced`), also at the initiator's `finish`. Unwitnessed endpoints, which only test code can still
build, follow nothing and resync after every loss.

Two bounds, given to `Endpoint::new` as `CatchUp { max_step, budget }`, limit what hellos can make a
party burn: `max_step` per pool and per hello (`CatchUpExceedsPolicy`), and `budget` in total over
both receive pools since the last applied sync response (`CatchUpBudget`). `CatchUp::NONE` follows
nothing. Both refusals come after verification, so they report where the genuine peer is. A refusal
fails the handshake, and the endpoint comes back unsynced, to be resynced. `Session::caught_up`
reports what a handshake burned.

`Initiator::abandon` and `Responder::abandon` give the pools back when no answer comes, still synced
if all four pools are witnessed, so that a lost hello or finished message is followed at the next
attempt instead of costing a reopen and a resync. An unwitnessed endpoint comes back unsynced and
resyncs first, as a reopened one would. A handshake step that **fails** hands its endpoint back in a
`HandshakeError` (`into_endpoint`, `into_parts`), **unsynced** whatever the failure: the next attempt
needs a fresh sync response from the peer, as after a reopen, so a forged handshake message can be
tried against one endpoint once per sync the peer answers (forged sync responses are not limited:
`authentication.md`). Nothing is reopened, so a refusal no longer
burns the up to one lease of each send pool that a reopen burns (`design-catch-up.md`, section 5;
`evidence-pad-consumption.md`, section 8). What the step spent before it failed stays spent, as after
`abandon`.

A hello that was never delivered can be delivered late, or replayed, once: the responder follows it
onto material the initiator has already spent and spends one slot on its own hello, which the
initiator follows next time. No session opens without the finished message. A hello that was
delivered is behind and refused before anything is read. No message format or version changes.

Tested (`session/catch_up_tests.rs`): each kind of loss in each direction, forged hellos aimed ahead
of the receiver at many offsets, replays of hellos delivered and never delivered, both bounds and the
budget made whole by a sync response, the boundary and range checks, a crash at each step of a
catch-up, a second user of the pool between check and spend, giving up a handshake, rollbacks under a
live endpoint, and a randomised run over a channel that loses and forges handshake messages and
records and replays hellos.

## Claims and lanes

An `Endpoint` claims its four pools for as long as it lives (`Pool::claim`: an operating-system lock
on the claim file made with each pool, released when the endpoint is dropped or its process ends; a
claim file that has been removed makes the claim fail, and it is never made again). A
second endpoint over any of them fails at `Endpoint::new` with `PoolInUse`, before anything is read
or spent. Witnessed pools already admit one handle at a time; the claim gives unwitnessed pools the
same rule for endpoints. A plain `Pool` handle is not stopped, so inspection (`Pool::recorded_stats`)
and replenishment from another process stay possible (`design-lanes.md`).

Concurrent sessions run on separate **lanes**, each a complete set of four distinct pools; `n`
sessions at once need `n` lanes. The lane a connection uses is chosen by the application and is
public. A busy lane fails at `Endpoint::new` (`PoolInUse`), or, over witnessed pools, already when
its pools are opened (`WitnessError::Busy`). A wrong one fails at the first hello, nothing spent:
`Authentication`, or `OutOfStep` or `ResyncExceedsPool` when the hello's offsets do not fit the lane.
A record carried to a session on another lane fails with `WrongSession`. Each lane has its own cursors, start-up rule, catch-up and resync.
`Endpoint::pool_ids` names the lane an endpoint holds. Material cannot move between lanes.

## Resynchronisation

Resynchronisation is needed at every start (the start-up rule, below) and when a peer is further
ahead than the catch-up bounds allow. It is a **request and a response**. The party that wants to resync calls
`Endpoint::sync_request` (a fresh random nonce, no pool material spent) and sends the request; the
peer answers with `Endpoint::sync_response`; the requester passes the response and its `SyncRequest`
to `Endpoint::resync`, which, for each of the four pools, **burns forward to the larger of the two
cursors**. Cursors never move backwards, so after both parties have asked once the pair is in step and
a new handshake works. A session, even a terminated one, returns its pools with
`Session::into_endpoint`.

```text
Request   'Q' ver 5 role nonce[16]                                       (19 bytes)
Response  'S' ver 5 role nonce[16] cursors[4 x 8] tag[16]                (67 bytes)
```

**The response is authenticated.** One whose authentication cursors are not slot boundaries, or whose
encryption cursors are not multiples of 8, is refused before any material is read (sync version 5). Its tag is a **one-time MAC** (`cybermesh_trust::mac::tag_one_time`)
over the whole body, nonce included: the responder spends 32 fresh bytes from its send authentication
pool (one slot: a hash key, then a pad) and reports its cursors **after** spending them, so the message names
where its material is. The requester reads those 32 bytes at that offset in its own copy of the pool
**without consuming them** (`Pool::peek_slot`, for verification only), verifies the tag, and only
then changes anything. Forged, tampered, reflected (wrong role) and replayed responses are refused
before any state changes: a forger has none of the material, so succeeds with probability at most
`(blocks + 1) / 2^128` per message and burns nothing. A response naming material the requester has
already spent is refused (`SyncStale`).

**The response is fresh.** `resync` accepts a response only if it echoes the nonce of the
`SyncRequest` it is given (`SyncNotRequested` otherwise), and a `SyncRequest` is used by one
successful resync. A genuine response that the peer made for an earlier request therefore cannot
be accepted by a party that has restarted since: its new request has a new nonce, and the old
request is gone with the old process. The nonce is public and needs uniqueness, not secrecy. This
closes the hole the TLA+ model found, where a restored party accepted a genuine but old message that
burned nothing past what it had used (`formal-model.md`); the test
`a_stale_genuine_response_is_refused_by_a_restored_side_which_then_heals_properly` pins it.

After authentication, burning forward is safe as before: every byte below a party's cursor is
already spent or erased on that side, so burning can only waste material. It is bounded by the pool
size (`ResyncExceedsPool`), the caller's `max_burn` per pool (`ResyncExceedsPolicy`), and a gap no
sequence of records can produce, under 8 bytes (`Misaligned`). All four targets are validated
before anything is burned. The 32 bytes the response spent are spent, not burned, and are not
counted in the report. A refused response leaves the `SyncRequest` usable.

**The start-up rule.** A party that might have been restored should **request first and answer only
after it has applied a fresh response**: answering spends 32 bytes at the responder's own cursor,
which on a restored party are bytes it already used (the peer refuses such an answer as stale, and
its tag reuses a key and pad; `known-issues.md`, #1). Nothing local tells a party that it was
restored, so the rule applies to **every start**, and the code enforces the part that matters for a
session: an `Endpoint` is unsynced when it is opened, and `Initiator::start` and `Responder::accept`
return `NotSynced` until `Endpoint::resync` has applied a fresh response to a request of its own
(`is_synced`; an in-step response counts and burns nothing). Answering is allowed while unsynced, because
two parties that start together would otherwise both wait for the other; the model shows that
answering reuses at most an authentication slot the in-step peer has already spent. Each party
therefore runs one request and response before the first hello, in both directions. The flag is in
memory only (a restart or restore clears it), the endpoint a `Session` hands back stays synced, and
the code was tested against the rule, not re-modelled. An endpoint kept in memory across a rollback of
its disk keeps its flag if its pools are unwitnessed (witnessed pools notice the rollback and close
the gate), which is why only witnessed endpoints follow hellos and stay synced when a handshake is
given up. Nothing stops a caller using the pools without an `Endpoint`.

**What it does not fix** (with unwitnessed pools). A message of the restored party's that was lost or in flight at the restore:
its slot was used and seen on the wire, but the peer never accepted it, so the restored party reuses
it and no exchange can tell it (needs durable local state, #1). Both parties restored to the same
moment is not detected. Nonce uniqueness is assumed (a whole-VM restore can also restore the random
number generator), and so is that a `SyncRequest` does not outlive the restore: a process that keeps a
request while only its disk is rolled back could still accept a response made for that request. 

**With witnessed pools** (`design-restore-witness.md`) the pool burns forward past everything its witness
says was spent, which covers lost and in-flight messages and both parties restored, as long as the
witness was not rolled back too. Receive pools must use a lease of 1. After a restart, a peer's
`max_burn` has to allow about one lease. No message format changes.

**A forged request costs the responder 32 authentication bytes** and leaves the pair
out of step until the peer follows the responder's next hello, or a resync; a flood of them also
spends the peer's catch-up budget. This is pinned by a test as a known cost and is in line with
availability not being protected.

Tested: a lost record, losses in both directions and a crash with records in flight, a session
terminated by tampering, an in-step exchange that burns nothing, replays and stale responses,
a response accepted once and only for its own request, forged responses (right shape and wrong tag,
at and far ahead of the right offset; every body byte flipped; the tag flipped; a reflected
message; one byte of the receiver's material changed; beyond the pool) with the pools unchanged
afterwards and 300 further forgeries leaving them unchanged, a genuine response beyond the policy,
erased bytes on disk, a property test over random loss patterns, the restore scenarios, and the
cost of a forged request. Mutation checks: skipping the nonce comparison, the used-request check,
the request-role check, or the marking of a used request each fail a test.

## Limitations

* **No post-compromise recovery.** Whoever copies the unspent pools can read and forge all
  future traffic until they are replaced.
* **Availability is not protected.** An active attacker can end any session by injecting or
  altering one record.
* **Recovery burns material.** Following a hello is automatic within the catch-up bounds;
  resynchronisation, needed at every start and beyond the bounds, is manual, needs a quiescent pair,
  and after a restore the order of the two messages matters. A second endpoint over the same pools
  is refused (`PoolInUse`), but a plain `Pool` handle is not, and can still desynchronise an
  unwitnessed pair (`design-lanes.md`).
* **Cost.** One secret byte per plaintext byte plus 5, rounded up to a multiple of 8 (at least 8 per
  record), plus a 32-byte authentication slot per record, and 64 / 32 authentication bytes per handshake. Throughput is bounded by
  provisioning.
* The pools are provisioned out of band: this crate does not establish keys. ITSAKE (IACR ePrint
  2026/222, Jacqmin and Lienardy, February 2026) is a two-message protocol from a pre-shared secret
  with entity authentication and forward secrecy, proven without computational assumptions; it is a
  preprint with no peer-reviewed venue found, only its abstract was read, and it is **not
  implemented**. Other information-theoretic key establishment was not evaluated
  (`literature-review.md`).
* Variable-time record handling on secret data is not claimed constant time; no timing review.
* Wire formats are versioned (`ver = 3`; sync messages `ver = 5`) but not frozen.
