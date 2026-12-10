# Trust Fabric: Tamarin model of the transport

Status: **machine-checked for a symbolic model, reviewed once during development, not
independently. Experimental, unaudited.** Step 3 of `design-handshake-proof.md`. The model is in
`formal/tamarin/` (Tamarin 1.12.0, Maude 3.5.1) and was written against `session.rs` and `resync.rs`
as of commit `d4f044a`. `formal/tamarin/check.sh` runs every configuration listed in
`expected.txt` and fails on any result that differs, on a missing lemma, and on any wellformedness
warning. CI runs it (`.github/workflows/tamarin.yml`) after checking that `Transport.spthy` is what
its generator builds. Machine-checked means the lemmas follow from the model. It does not mean the
model describes the Rust code correctly: section 4 lists where it differs. Known issue #3 stays
open.

## 1. What is modelled

The model is symbolic (Dolev-Yao): the adversary sees, drops, replays, reorders and builds every
message, and cannot make a tag without the key and pad it is made from.

* **Lanes and pools.** Each lane has two parties, an initiator and a responder, and four pools. Each
  direction has a secret seed; slot n of a direction's authentication pool is a key half `kh(d, n)`
  and a pad half `ph(d, n)`, and its encryption pool gives one segment `eh(d, n)` per record. The
  same position always gives the same material, so a position used twice is reuse, not fresh
  material.
* **State.** Each party has one state fact holding its four cursors and its mode (endpoint, inside
  a resync, waiting initiator, waiting responder, session). The four cursors are also kept as
  separate facts that only rules moving them forward touch.
* **Handshake.** `Initiator::start`, `Responder::accept` and both `finish` calls, with the
  transcript binding of `session.rs`: the responder's hello is tagged over its header and the
  initiator's complete hello, the finished message over both hellos. A hello is checked against the
  slot it names before anything is spent. A hello ahead of the receiver's copies is followed: the
  copies burn forward to its cursors, and then its slot is spent, in two steps. `abandon` and
  `into_endpoint` give the pools back.
* **Records.** `seal`, `close` and `open`: the tag covers session id, direction, sequence number and
  ciphertext; the receiver checks the tag against the pad at its own cursor before spending, then
  decrypts with the segment at its own encryption cursor, whatever that gives.
* **Resynchronisation.** `sync_request` (a fresh nonce), `sync_response` (one slot as one-time
  material, cursors after spending) and `resync` (nonce, role and stale checks, verify, spend, then
  each cursor burns forward to the larger of the two, pool by pool).
* **Restarts and failures.** An endpoint can be reopened from any state: unsynced, in a new epoch,
  with its requests and session keys gone. Any cursor of an endpoint may move forward without being
  used.
* **Restore** (switch `RESTORE`). A backup records a party's cursors; a restore puts them back and
  reopens the endpoint. Pools are then unwitnessed: catch-up is off and an abandoned handshake leaves
  the endpoint unsynced, as in the code's unwitnessed endpoints. `Endpoint::new` now refuses
  unwitnessed pools (`evidence-pad-consumption.md`), so this configuration models the attack that
  refusal prevents; only test code can still build such an endpoint.

## 2. What is proved

Every lemma below is verified in the base configuration, each in its own run. A proof may use only
the lemmas above it, each of which is proved in its own run, so in the order of the file every lemma
holds. Lemma names are those of `formal/tamarin/gen/lemmas.spthy`.

| Lemma | Statement | Plan item |
|---|---|---|
| `no_auth_reuse`, `no_enc_reuse` | a sender uses each slot of its authentication pool once, in one role, and each encryption segment once | A3, no position used twice |
| `recv_matches_send` | a receiver uses a slot only in the role its sender used it for (hello, pad, sync) | no position in two roles |
| `resp_hello_genuine`, `resp_hello_once` | the responder accepts only a hello its peer's direction made, byte for byte, and each at most once | agreement on the initiator's hello |
| `init_agreement` | the initiator finishes only with the hello its peer made in answer to exactly its own hello | P7, agreement for the initiator |
| `resp_agreement` | the responder finishes only if the initiator that made the hello finished on the same two hellos | P7, agreement for the responder |
| `base_once` | each party starts each session (one session id) at most once, so the two agreement lemmas are injective | injectivity |
| `enc_lockstep` | the receiver of record n of a direction decrypts it with the segment its sender used | P6 (the encryption cursors agree) |
| `record_agreement`, `record_once` | every record accepted is the sender's record with that sequence number, in that session and direction, decrypted to what was sent, and is accepted once | order, replay, reflection, cross-session replay |
| `data_secret` | the data of a record never reaches the adversary | see below |
| `reach_handshake` | a handshake completes | sanity |

Downgrade has no lemma of its own: the profile is a field of both hellos, which the agreement
lemmas cover byte for byte, and there is no negotiation. Truncation follows from `record_agreement`:
a close record is accepted only as the sender's close record with that sequence number. A lane is
named by its seeds; the agreement lemmas name the initiator's direction, and that it pairs with this
responder follows from how lanes are made, not from a lemma.

`data_secret` is weak on its own: no rule gives the adversary what a reused key or pad would leak, so
it holds even where a segment is reused. Confidentiality (P6) rests on `no_enc_reuse` and
`enc_lockstep` together with the one-time pad, which is argued in `security-statement.md`.

The helper lemmas (`sid_origin`, `iw_inv`, `sess_base`, `sess_send`, `sess_recv`, `base_init`,
`base_resp`, `sent_once`) state invariants the proofs above need: where a session id comes from, what
a waiting initiator holds, and how a session's encryption cursors follow from where it started and
the records it sent and received.

Further existence lemmas show that rules the safety lemmas could otherwise satisfy vacuously can fire:

| Lemma | Trace | Configuration |
|---|---|---|
| `reach_records` | a record each way, each decrypted to what was sent | `TRIM_RECORDS` |
| `reach_close` | a close record received | `TRIM_RECORDS` |
| `reach_catch_up` | the initiator gives up its hello; the responder follows the next one | `TRIM_CATCH_UP` |
| `reach_initiator_follows` | the responder's hello is lost; the initiator follows the next one | `TRIM_IFOLLOW` |

`reach_resync_heals` (a record is lost; a resync follows the sync response's slot, burns the
encryption copy forward, and the next handshake completes) is in the model but **was not found**:
Tamarin ran out of a 10 GB heap after 17 minutes in its trimmed configuration. So the rules that
follow a sync response that is ahead (`Resync_Follow`) and burn a cursor that is ahead or behind
(`Burn_*_Ahead`, `Burn_*_Behind`) are not shown to fire, nor are the following of an encryption
cursor alone or with the authentication cursor (`RFollow_A0E1`, `RFollow_A1E1`, `IFollow_A0E1`,
`IFollow_A1E1`), `into_endpoint`, reopening and the rules that move a cursor forward unused. A
safety lemma holds vacuously for a rule that never fires; for these rules the lemmas are not shown
to say anything. A resync with equal cursors (`Resync` and the `Burn_*_Eq` steps) does fire: it is
part of the restore trace of section 3.

## 3. Validation

A model that proves everything may prove it for the wrong reason. Two kinds of check say it can
find attacks.

**The known restore attacks (known issue #1).** With `RESTORE`:
* `restore_lost_hello_reuses_slot`: a hello lost before its sender is restored; after a resync the
  next hello uses the same slot. **Found** (a trace, 23 steps).
* `restore_both_reuse_pad`: both parties restored to the same moment; a segment is used twice.
  **Not found**: its trace is the longest (two handshakes, a record in each, two restores and a
  resync each way), and Tamarin ran out of memory (14 GB after 46 minutes depth-first, 12 GB after
  26 minutes breadth-first). The attack is real in the code: the test
  `restoring_both_parties_is_not_detected_and_reuses_the_pad` shows it, and so does the TLA+ model
  (`formal-model.md`). This model does not.

**Mutations.** Each switch removes one protection (for `MUT_NO_BINDING`, both parts of one: the hello bytes and the session id check).

| Switch | What is removed | Result |
|---|---|---|
| `MUT_NO_BINDING` | the binding of the responder's hello to the initiator's: both the hello bytes in its tag and the initiator's session id check | **attack found**: the initiator finishes on a responder hello made for its earlier, abandoned hello (`mut_no_binding_attack`) |
| `MUT_CONSUME_FIRST` | the receiver spends a record's slot and segment before it checks the tag | **attack found**: the receiver spends a slot its sender never used (`mut_consume_first_attack`; `recv_matches_send` fails) |
| `MUT_CT_UNTAGGED` | the record tag does not cover the ciphertext | **attack found**: a record is accepted with the adversary's ciphertext under the sender's tag (`mut_ct_untagged_attack`) |
| `MUT_NO_TRANSCRIPT` | the hello bytes in the tags, keeping the session id check | **inconclusive**: no attack found, and 19 of 21 lemmas still hold, but `init_agreement` and `resp_agreement` were neither proved nor refuted (Tamarin ran out of a 10 GB heap after 21 and 31 minutes). The fresh session id inside both hellos may carry the agreement on its own; that is not shown |
| `MUT_NO_DIR` | the direction in records | **no attack**: all 21 lemmas still hold. Each direction has its own session key and its own pool, so a reflected record fails its tag; in this model the direction byte is a second protection |
| `MUT_NO_SEQ` | the sequence number in records | **inconclusive**: no attack found, and 20 of 21 lemmas still hold, but `record_agreement` was neither proved nor refuted within 36 minutes. Each record is checked against the pad at the receiver's cursor, which may enforce the order on its own; that is not shown |

The existence lemmas (the sanity lemmas, the restore attacks and the mutation attacks) pin the
positions of the trace they ask for and run in a trimmed configuration (`TRIM_*`) that removes rules
the trace does not use. Removing rules only removes traces, so a trace found there is a trace of the
full model. They come before every reuse lemma, and `check.sh` refuses one that does not: where a
reuse lemma is false (a restore, a mutation), assuming it could hide the trace.

The traces found start from endpoints that are already synced (section 4). In the code the same
steps follow the start-up exchange, at slots shifted by the slots that exchange spends; that is an
argument, not a found trace.

## 4. Where the model differs from the code

The rules were compared with the code by hand; a review during development (section 7) did the
same and found no check in the model that the code lacks. Where the model differs, it is meant to
have more behaviours than the code, so that a lemma proved here holds for every behaviour of the code
the model covers. That is an argument for each point below, not a theorem.

* **Tags are perfect.** A forgery never succeeds here; in the code it succeeds with probability at
  most `(n+1)/2^128` per check, plus the zero-word term. That bound is the subject of
  `security-statement.md` and `proofs-lean.md`; this model is about the protocol logic around it.
  Reuse of a key or pad is visible as reuse of a position, not as a forgery or a leak.
* **Positions, not bytes.** A record uses one encryption segment, whatever its length; frame
  lengths, word alignment, slot boundaries and offset arithmetic are not modelled. Kani covers part
  of that on the Rust code: `check_offsets`, `burn_to` and the frame length (`proofs-kani.md`, which
  lists what it leaves out). Pools never run out, and replenishment is not modelled. Version bytes,
  frame and ciphertext lengths and domain strings are left out of the tagged messages, which only
  gives the adversary more freedom.
* **Bounds.** The catch-up bounds (`max_step`, budget) and resync's `max_burn` only refuse more, so
  the model follows any gap.
* **Start-up.** Endpoints start synced: the code's first request and response is one of the resyncs
  the model allows at any time. A reopened endpoint is unsynced.
* **Failures part way through a step.** A step of the model is atomic. The code can fail part way
  through a seal (encryption pad spent, slot not), a finish (the peer's slot spent, no finished
  message sent), a catch-up (authentication copy burned, encryption copy not) or a resync (some pools
  burned, the response's slot not yet spent: the code spends it last, the model first). Each such
  state is the state before the step with some cursors moved forward. Afterwards the endpoint is
  dropped and reopened, or given back by `into_endpoint`, or kept after a failed `resync`, synced or
  not; the model reaches the same state by reopening or giving the endpoint back and moving those
  cursors forward, which it allows in any endpoint state. A witnessed pool that reopens at its witness
  floor is the same case. A failed handshake step hands its endpoint back unsynced, in the same epoch
  (`HandshakeError`); the base model has no such state (the restore configuration does, through
  `abandon`), but the endpoint given back synced in that epoch,
  with the same cursors moved forward, can do everything it can: unsynced only refuses `start` and
  `accept` until a resync, which the model allows at any time.
* **Witnessed and unwitnessed pools.** The base model is witnessed (catch-up on, abandon keeps the
  endpoint synced); without a restore, an unwitnessed endpoint's behaviours are a subset. The restore
  configuration is unwitnessed. A witness itself is not modelled (the TLA+ model has one,
  `formal-model.md`).
* **One holder per pool, one call at a time.** Claims, lanes on separate pools and the absence of a
  second user of a pool are assumed (A3), not modelled. Each party's calls are serialised; the code's
  `Endpoint` methods take `&self`, and concurrent calls on one endpoint (a `sync_response` during a
  `resync`) are not modelled.
* **Sync requests belong to an opening.** A request is usable only in the epoch it was made in. The
  code checks role, nonce and whether the request was used, and a caller that keeps a `SyncRequest`
  across a restore of the disk only could use it; `transport-protocol.md` states that assumption.
* **Typing.** Fields a party echoes from the network (session id, nonce, role) are typed as names,
  which they are on the wire: fixed-length atomic fields.
* **Bookkeeping.** The session's starting encryption cursors and two tokens marking a waiting
  handshake are ghost state: they change no behaviour and let the proofs state invariants.
* **Generated.** `Transport.spthy` is built by `formal/tamarin/gen/build.sh` from `gen.py` and
  `lemmas.spthy`; passes add the cursor actions and facts and the switches from each rule's state
  before and after. The generator is trusted to do that faithfully; the built file is what Tamarin
  checks and what a review should read. Tamarin's derivation checks are off (`--derivcheck-timeout=0`):
  with them on they flag the gap variables of the rules that follow a cursor forward, which are bound
  by matching on purpose.

## 5. What this does not show

* That the Rust code is the model: the correspondence was written by hand from `session.rs` and
  `resync.rs`, and nothing checks it when the code changes.
* Anything probabilistic: see `proofs-lean.md`.
* Liveness: that a handshake or a resync eventually succeeds.
* Protection against a restore: the restore configuration finds the known attacks; known issue #1
  stays open.

## 6. Running it

```sh
cd formal/tamarin
gen/build.sh          # rebuild Transport.spthy after changing gen/
./check.sh            # every configuration in expected.txt
```

`Transport.oracle` orders proof goals; Tamarin calls it (it needs `python3`). One lemma alone:
`tamarin-prover --prove=NAME -D=SWITCH Transport.spthy`.

## 7. Review during development

One review, made before merging and not independent of the project, compared the rules with
`session.rs` and `resync.rs`, loaded every configuration and reran one attack search. It found no
check in the model that the code lacks. Its findings and what was done:

| Finding | Fix |
|---|---|
| `check.sh` matched Tamarin's success line ("All wellformedness checks were successful") as a warning, so it could never pass | it matches only failed checks |
| The model had no restart, and no way to reach the states a failure part way through a step leaves; the documents said every trace of the code is a trace of the model | `Reopen` and the `Waste_*` rules added; section 4 states each difference and why the model's behaviours include the code's |
| A lemma dropped from the model would go unnoticed | `expected.txt` gives the number of base lemmas, and `check.sh` compares it |
| Several rules were never shown to fire | three existence lemmas added; two are found, and section 2 lists the rules still not shown to fire |
| `data_secret` was called P6, but no rule makes a reused pad leak | section 2 says what it shows |
| The traces found start synced; `MUT_NO_BINDING` removes two things; requests are tied to an epoch; derivation checks are off | stated in sections 3 and 4 |
| `MUT_CT_UNTAGGED` did not cover close records | it does |
| CI kept no output, the version check could fail on a closed pipe, and nothing enforced that existence lemmas come before reuse lemmas | logs are uploaded, the version is read into a variable, and `check.sh` refuses a lemma checked on its own that comes after a reuse lemma |
