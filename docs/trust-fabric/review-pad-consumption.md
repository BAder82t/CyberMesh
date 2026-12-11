# Trust Fabric: review package for pad consumption (known issues #1 and #2)

Status: **Experimental, unaudited. Prepared for an independent review; no review has taken place.**
Known issues #1 and #2 (`known-issues.md`) stay open and Critical until one has. This is Part B of the
outside review package; `review.md` gives the review target, the scope, the checks for both parts and how
to report. Part A, the handshake (#3), is `review-transport.md`. Nothing here claims more than the
documents it points to.

## 1. The claim

From `evidence-pad-consumption.md`, section 1:

> **Pad or authentication material that a party has used is never used again by that party, for any
> message, in any supported scenario. Where a party cannot establish that its material is unused, it
> refuses to communicate (fails closed).** Availability does not take precedence.

The supported scenarios, and those refused or not supported, are the table in the same section. The
claim is **tested and model-checked within bounds, not proved**: by tests on real pool files, among them
adversarial runs with an oracle checked after every action, by a bounded TLA+ model and by Kani harnesses
on the offset arithmetic. Every case where the parties cannot reconcile ends in a refusal that changes
nothing, or in a burn forward (`evidence-pad-consumption.md`, section 6).

What the claim rests on, beyond the code:

| Assumption | Where it is stated | Known issue |
|---|---|---|
| The witness is not rolled back with its pool. The file witness, the only backend, must be on another file system than the pool (refused otherwise), but that does not ensure it: a whole-disk, image or virtual-machine rollback takes both file systems | `evidence-pad-consumption.md`, R9; `design-restore-witness.md` | #1 |
| A write that `sync_data` or `sync_all` returned from survives a crash, on the target platforms. No test cuts power | `evidence-pad-consumption.md`, section 8 | #1, #5 |
| Exclusion between handles is by file locks (`File::lock`, `File::try_lock`), which are advisory: a process that writes the files without taking them is not excluded, and on network file systems a lock may not exclude a second claim in one process | `design-lanes.md`, section 5 | #2 |
| A sync request's 16-byte nonce, from the system random source (`getrandom`), is not repeated | `known-issues.md`, section 1 | #1 |
| The peer is honest about its cursors. A lying peer is bounded only by the catch-up budget and the caller's `max_burn` | `evidence-pad-consumption.md`, section 1 | #2 |
| The pools are used only through the transport. `Pool` opens unwitnessed pools only in tests and with the `unprotected-pools` feature, and a plain `Pool` handle is not stopped by an endpoint's claim | `evidence-pad-consumption.md`, section 8; `known-issues.md`, section 2 | #1, #2 |

## 2. Documents, in reading order

1. `known-issues.md`, sections 1 and 2: the two issues, what exists and what would close them.
2. `evidence-pad-consumption.md`: the ledger. The invariant and supported scenarios (section 1), every
   path by which used material could come back and its control (section 2, R1 to R11), the TLA+ results
   (section 4), the adversarial runs and scenarios (section 5), synchronisation and the refusals
   (section 6), recovery (section 7), findings and limits (section 8), and the classification it
   recommends for a reviewer's decision (section 10).
3. `design-restore-witness.md`: the witness, its record and the burn to its floor.
4. `design-replenish.md`: how new material is added, whole or not at all (R6).
5. `design-peer-sync.md`: the plan for #2, and verification before anything is spent.
6. `design-auth-slots.md`: the layout of an authentication slot, which the checks read by offset.
7. `design-catch-up.md`: following a peer that is ahead, the handshake gate, and what a failed
   handshake step hands back.
8. `design-lanes.md`: claims and lanes, so that one set of pools has one user (R7).
9. `formal-model.md`: the TLA+ model; the sections on start-up, the witness, witness rollback and faults,
   and verify-first and catch-up.
10. `transport-protocol.md`: the protocol as implemented, for reference.
11. `review-transport.md`, section 3: how A1 (no restore) and A3 (position discipline) enter the security
    statement of Part A.

## 3. Where the controls are in the code

Functions are named as they are at the target commit.

| Control | Code | Main tests |
|---|---|---|
| The witness record: bound to its pool by SHA-256 over the pool id, a sequence number and the mark; two slots written alternately; refused if group or others have any permission; locked while a handle holds it; never lowered | `crates/cybermesh-entropy/src/witness.rs`: `FileWitness::enroll`, `FileWitness::claim`, `encode`, `decode`, `check`, `FileClaim::raise`, `lies_within`, `shares_file_system_with`, `same_file_system`; `check_witnessing` in `lib.rs` refuses a witness inside the pool directory or on its file system | `witness_tests.rs` |
| Burn to the witness floor at open; a rollback under a live handle is seen at its next use | `crates/cybermesh-entropy/src/lib.rs`: `Pool::open`, `attach`, `settle`, `burn_locked` | `witness_tests.rs`; transport `resync/witness_tests.rs` |
| The order of a reservation: the witness first (raised, when the reservation would pass its floor or end less than a minimum reservation short of it, to a floor about a lease further on), then the cursor written ahead, then the bytes read, refused if they hold an erased word, erased and synced | `Pool::reserve_locked`, `floor_for`; `Pool::lock` takes the cross-process lock | `tests.rs`, `slot_tests.rs`, `word_tests.rs`, crash hooks `crash_after_witness`, `crash_after_cursor` |
| Replenishment commits a batch whole, named by its offset | `Pool::replenish`, `replenish_locked`, `append`, `discard_uncommitted` | `replenish_tests.rs` |
| One user per pool | `Pool::claim` (a claim file, locked); a witnessed pool also admits one handle | `claim_tests.rs`, `tests/claim_process.rs`, transport `session/lane_tests.rs` |
| Unwitnessed pools exist only in tests and with the `unprotected-pools` feature; the transport refuses them | `Witnessing` in `crates/cybermesh-entropy/src/lib.rs` (`#[cfg(any(test, feature = "unprotected-pools"))]`); `crates/cybermesh-transport/src/session.rs`: `Endpoint::new`, `build` (`TransportError::Unwitnessed`) | `an_endpoint_refuses_any_unwitnessed_pool_and_claims_and_spends_nothing` (`session/catch_up_tests.rs`); the unwitnessed control of `session/adversary_tests.rs` |
| Verify before spending, then check that the bytes spent are those checked | `check_hello_at`, `check_unspent`, `peek_next_slot`, `spent_what_was_checked`; `Pool::peek_unspent`, `Pool::peek_slot` | `session/verify_first_tests.rs` |
| Cursor checks and forward-only burns | `check_offsets`, `offsets_aligned`, `offsets_fault`, `burn_to`, `burn_plan`, `unreservable_gap`, `burn_chunk` | Kani `check_offsets_*` and `burn_*` (`session/kani_proofs.rs`); `session/slot_tests.rs` |
| Catch-up from a verified hello, within bounds and a budget, on witnessed endpoints only | `follow_hello`, `charge_catch_up`, `CatchUp` | `session/catch_up_tests.rs` |
| The handshake gate: `Initiator::start` and `Responder::accept` refuse (`NotSynced`) until a fresh sync response has been applied since the endpoint was opened, since a handshake step on it failed, or since a rollback was seen | `Endpoint::require_synced`, `restore_detected` (a rollback seen); `HandshakeError::new`, `step` (a failed step) | `session/refusal_tests.rs` (each refusal of a step, with the endpoint kept and the spend-log oracle), `session/catch_up_tests.rs` |
| Resynchronisation: a nonce challenge, a tag from 32 fresh bytes, verification before any burn, forward-only burns | `crates/cybermesh-transport/src/resync.rs`: `Endpoint::sync_request`, `sync_response`, `resync` | `resync/tests.rs`, `resync/witness_tests.rs` |
| Test instrumentation (`#[cfg(test)]` only): a log of every position each party uses, read by the oracle | `session::spend_log` (`session.rs`), recorded in `hello_slot`, `pad_slot`, the record pads of `Session::seal_frame` and `Session::open_inner`, and the sync response in `resync.rs` | `session/adversary_tests.rs` |

## 4. Machine checks

Run from the root of a checkout of the target (`review.md`, section 2). Times are on a 14-core Apple M3
Max laptop.

| Check | Command | Expected result | Time |
|---|---|---|---|
| Tests of the three crates | `cargo test --locked -p cybermesh-entropy -p cybermesh-transport -p cybermesh-trust --all-features` | all pass: at the time of writing 92 in `cybermesh-entropy` (one more, `claim_holder`, is ignored: it is the child process that `a_claim_held_by_a_process_that_dies_is_released` starts), 125 in `cybermesh-transport`, 40 in `cybermesh-trust` | in a whole-workspace run measured when this package was prepared, 62 s and 110 s for the first two test binaries |
| Adversarial runs | `CM_ADVERSARY_RUNS=400 cargo test --locked -p cybermesh-transport --release --lib adversary_tests` (`CM_ADVERSARY_ACTIONS` sets the actions per run, 160 by default) | every test in `adversary_tests` passes, with the figures of `evidence-pad-consumption.md`, section 5: no reuse in the supported modes; the two controls, `the_oracle_sees_the_reuse_on_unwitnessed_pools` and `the_oracle_sees_the_reuse_when_the_witness_is_restored_with_its_pool`, must find reuse | 2,076 s; the default run, 12 seeds per mode, is part of the tests above |
| TLA+ model (all of it is about pool use and resynchronisation) | `TLA2TOOLS=/path/to/tla2tools.jar formal/tla/run.sh` for all 49 configurations, `--fast` for the 45 that CI runs on pull requests, or the names of configurations | each gives the result `run.sh` expects; `startup_both_witness_rollback_auth` must be violated (the limit R9); `formal-model.md` and `evidence-pad-consumption.md`, section 4, give what each shows | `review.md`, section 3 |
| Kani harnesses | `cargo kani -p cybermesh-transport` | 16 harnesses verified; those that bear on this part are `check_offsets_*` and `burn_*` | `review.md`, section 3 |

Mutations recorded in the ledger, which a reviewer can repeat by hand: removing the unsync from
`HandshakeError::new` fails 12 of the 16 tests of `session/refusal_tests.rs`, and the random runs at 60
seeds in both modes (`evidence-pad-consumption.md`, section 8).

What a pass means: the tests hold in the cases they run, with two parties, one lane and bounded pools
and action counts; TLC found no violation in a small bounded space of a model written by hand; Kani's
assertions hold for the arithmetic, within each harness's bounds. None of these is a proof that material
is never reused.

## 5. Known gaps

Collected from `evidence-pad-consumption.md`, sections 1 and 8, and `known-issues.md`, sections 1 and 2;
those are authoritative.

* **A rollback that reaches the witness** brings back used material, and the reuse is real (the control
  of section 5 of the ledger and `startup_both_witness_rollback_auth`). Closing #1 needs a witness such a
  rollback cannot reach, such as a hardware counter or a remote log; none exists here.
* **Where the witness lives is checked by path and by file system only.** A witness inside the pool's
  directory or on its file system (its device) is refused; one on another device that is rolled back
  with the pool's is accepted: another partition or volume of the same disk or container, another btrfs
  subvolume, another ZFS dataset under a recursive snapshot, another disk of the same image or virtual
  machine. A custom `Witness` implementation answers both
  checks itself, and the pool trusts the answers.
* **A plain `Pool` handle is not stopped by an endpoint's claim.** Unwitnessed pools exist only in tests
  and with the `unprotected-pools` feature; nothing else in the repository opens a pool.
* **Durability** rests on the platform's sync; no test cuts power. A crash between the two reservations
  of one record is argued from the forward-only burn, not tested.
* **Bounds.** The random runs use two parties, one lane, pools of 64 KiB and 16 KiB and 160 actions; the
  TLA+ model uses 3 slots per pool and 2 to 4 messages, depending on the configuration
  (`formal-model.md` gives each), and is not derived from the code. In the `WitnessFaults` configurations the branch in which an old floor is still at or
  above every cursor is not reached.
* **The Tamarin model has no witness**; its restore configuration is unwitnessed.
* **Open parts of #2** (`known-issues.md`, section 2): resynchronisation is manual and needs a quiescent
  pair; one lane carries one session at a time, with no multiplexing within a set of pools; nothing agrees
  on what was lost, so a crash that loses records is healed by burning; a peer that lies about its cursors
  is not told apart from one that crashed.
* **Unwitnessed pools only**, and so refused by the transport: a message of a restored party that was
  lost or in flight when it was restored is used again, and no exchange can tell (`known-issues.md`,
  section 1).

## 6. Questions for the reviewer

1. Are the supported scenarios of `evidence-pad-consumption.md`, section 1, the right ones for the
   intended deployments, and are the refusals of section 6 an acceptable response to everything else?
2. The order in `Pool::reserve_locked` (witness, then cursor, then reading and erasing the bytes) and the
   burn at `Pool::open` (`attach`, `settle`): can a crash at any point, a torn write of the witness record
   or of the cursor record, or what `sync_data` and `sync_all` do and do not guarantee on Linux and macOS,
   let a position be issued twice?
3. The lease: the witness is raised to a floor a lease ahead of the cursor, so a reopen burns up to one
   lease. Is `floor_for` right at the end of the pool, at slot boundaries, and for receive pools, which use
   a lease of 1?
4. The witness record: is binding it to its pool by SHA-256 over the pool id, a sequence number and the
   mark, with two alternating slots and the permission check, enough to refuse a record copied from
   another pool, torn or edited? Is an advisory lock enough to keep a second handle out?
5. The oracle of the adversarial runs: does every use of pool material in the transport go through a
   site that records it in `session::spend_log` (section 3 lists them), so that the no-reuse results
   cover every use?
6. Verify before spending: can any path spend material before its message has verified, or spend bytes
   other than those checked (`check_hello_at`, `check_unspent`, `peek_next_slot`,
   `spent_what_was_checked`)?
7. Catch-up: a receiver follows a verified hello that is ahead of it, within `CatchUp` bounds, and only
   when all four pools are witnessed, because an unwitnessed endpoint rolled back under it would follow
   and reuse its own send material (`design-catch-up.md`). Is being witnessed enough?
8. The handshake gate: every failing handshake step hands its endpoint back unsynced (`step`,
   `HandshakeError`). Can any sequence of calls reach a synced endpoint that has not applied a fresh sync
   response since it was opened, since a step on it failed, or since a rollback was seen?
9. Resynchronisation: are the nonce challenge, verification before any burn and forward-only burns
   enough, and does every refused resync leave the pool and witness files unchanged?
10. Claims and lanes: does a claim keep a second endpoint off any of a lane's pools, across processes,
    and is what a claim does not stop (a plain `Pool` handle) outside the transport's use?
11. Replenishment: is a batch committed whole or not at all under a crash at any step
    (`design-replenish.md`)?
12. The TLA+ switches (`WitnessRollback`, `WitnessFaults`, and those for start-up, verify-first and
    catch-up) against the code they stand for: does any behaviour of the code fall outside them in a way
    that matters?
13. Issue #1: can a witness that a rollback of the pool cannot reach (a hardware counter, a remote log, a
    quorum) be provided on the target platforms, and is the `Witness` trait the right interface for one?
14. Issue #2: is what remains availability only, as `evidence-pad-consumption.md`, section 10, suggests,
    and would that justify a lower severity after this review?
