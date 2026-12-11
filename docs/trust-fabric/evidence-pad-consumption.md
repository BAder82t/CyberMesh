# Evidence ledger: pad consumption under restore and synchronisation (known issues #1 and #2)

Status: **experimental, unaudited. No independent review has taken place.** Known issues #1 and #2
(`known-issues.md`) stay open and Critical. This ledger collects, in one place, what supports the
invariant below, what was added for it, and what is still not shown. It has been checked only by
reviews inside the project, which cannot close a Critical issue.

## 1. The invariant

> **Pad or authentication material that a party has used is never used again by that party, for any
> message, in any supported scenario. Where a party cannot establish that its material is unused, it
> refuses to communicate (fails closed).** Availability does not take precedence.

"Used" means issued by a pool for a hello, finished message, sync response or record, sent or
received. Burned material (skipped without being used) does not count as a use.

### Supported scenarios

| Scenario | Supported | How |
|---|---|---|
| A crash or restart between any two calls; inside a reservation; after any of the four pools of a resync; at each step of a catch-up | yes | cursors are written before material is used; a crash burns; the witness floor is written before the cursor. A crash between the two reservations of one record (sending or receiving) is argued from the forward-only burn, not tested |
| A restore of a pool directory from an older copy, **with its witness intact** | yes | the pool burns forward to the witness floor at open; a rollback under a live handle is caught at its next use |
| Both parties restored, to the same or different moments, witnesses intact | yes | each burns to its own floor; resync brings both to the larger cursor |
| Lost, duplicated, delayed, reordered, replayed, reflected, tampered or type-confused messages | yes | verify before consuming; strict order inside a session; a nonce on sync responses |
| Network partitions and asymmetric connectivity | yes | as above: a sender is only ever ahead, and catch-up or resync burns the receiver forward |
| A witness record missing, corrupt, of another pool, readable by others, held by another handle, or rolled back on its own behind its pool | refused | `Pool::open` refuses, so no endpoint can be built (fail closed) |
| Unwitnessed pools in the transport | refused | `Endpoint::new` returns `TransportError::Unwitnessed` (new, section 3) |
| A witness on the pool's own file system | refused | `Pool::create` and `Pool::open` return `WitnessOnPoolFileSystem` before anything is created or read; where the file system cannot be told (a path that cannot be read, a platform other than Unix) the witness is refused too (section 3) |
| A rollback that also rolls back the witness (whole-disk image, virtual-machine snapshot, a snapshot taken of both file systems together, anyone who can write the witness) | **no** | undetectable by the code; reuse follows (section 5); the file witness is the only backend |
| A witness that lies, or a peer that lies about its cursors | **no** | outside the threat model of the witness; a lying peer is bounded by the catch-up budget and `max_burn` only |
| A custom `Witness` implementation that keeps its records where the pool is restored | **no** | the trait is public; `FileWitness` is the only implementation provided. Every implementation must answer `lies_within` and `shares_file_system_with` (neither has a default), and the pool trusts the answers |

## 2. Paths by which used material could become available again (Unit A, steps 1 to 4)

| # | Path | Control | Evidence | Status |
|---|---|---|---|---|
| R1 | Restore of an **unwitnessed** pool directory | `Endpoint::new` refuses unwitnessed pools (new) | `an_endpoint_refuses_any_unwitnessed_pool_and_claims_and_spends_nothing`; the reuse the refusal prevents: `resync::restoring_both_parties_is_not_detected_and_reuses_the_pad`, `a_restored_side_that_speaks_first_is_refused_as_stale_and_reuses_authentication_material`, the unwitnessed control of section 5 | refused by the transport; `Pool` opens unwitnessed pools only in tests and with the `unprotected-pools` feature (section 8) |
| R2 | Restore of a **witnessed** pool directory | burn to the witness floor at open | entropy `a_restored_pool_never_offers_spent_bytes_and_says_so`, `no_offset_is_issued_twice_across_random_restarts_and_restores`; transport `a_restored_party_never_reuses_material_of_a_message_that_was_lost`, `restoring_both_parties_reuses_nothing`; section 5; TLA+ `startup_both_witness_*` | supported |
| R3 | Rollback of the pool files under a live process | the handle remembers its cursor; a lower one on disk burns to the floor and closes the handshake gate | entropy `a_rollback_under_a_live_handle_is_caught_at_the_next_use`, `peeking_after_a_live_rollback_refuses_spent_offsets`; transport `a_rollback_under_a_live_endpoint_closes_the_gate_until_it_syncs_again`, `a_rollback_between_start_and_finish_is_refused_before_anything_is_spent`; TLA+ `startup_both_witness_keepflag` | supported |
| R4 | Crash between the witness write and the cursor write | the floor is written first, so the gap is burned | entropy `a_crash_after_the_witness_write_burns_and_is_not_called_a_restore`; TLA+ `RaiseOnly` in `*_witness_faults` (new) | supported |
| R5 | Crash between the cursor write and the use of the bytes | the bytes are burned | entropy `a_crash_after_the_cursor_burns_material_and_never_reissues_it` | supported |
| R6 | Crash during a replenishment | batches commit whole, named by their offset | entropy `random_crashes_and_retries_never_issue_a_byte_twice` (`design-replenish.md`) | supported |
| R7 | Two users of one pool | the endpoint's claim; a witnessed pool admits one handle | `session::lane_tests`, entropy `only_one_handle_may_hold_a_witnessed_pool` and `crates/cybermesh-entropy/tests/claim_process.rs` | supported |
| R8 | Resync or catch-up moving a cursor backwards | every cursor move is a forward burn; targets are validated before anything is burned | Kani `burn_*` and `check_offsets_*` (arithmetic); `forged_and_tampered_messages_burn_nothing`; interrupted resync and catch-up (section 5) | supported |
| R9 | A restore that also restores the witness | none possible in software | section 5 control; TLA+ `startup_both_witness_rollback_auth` (new) finds the reuse | **not supported**: the documented limit of the file witness |
| R10 | The witness rolled back on its own | refused if a cursor is past the old floor; otherwise burned forward to it | entropy `a_witness_behind_the_pool_stops_the_pool`; `every_witness_fault_stops_the_party_and_nothing_is_used` (new); TLA+ `WitnessBehind` (new; see section 4 for what it shows) | supported (refusal) |
| R11 | The witness missing, corrupt, of another pool, readable by others, or busy | refused | entropy `a_missing_witness_record_stops_the_pool`, `a_corrupt_witness_record_stops_the_pool`, `only_one_handle_may_hold_a_witnessed_pool`; `every_witness_fault_stops_the_party_and_nothing_is_used` (new: missing, corrupt, another pool's record, permissions, behind); TLA+ `WitnessFail` (new; section 4) | supported (refusal) |

Witness assumptions checked against the code (`crates/cybermesh-entropy/src/witness.rs`): each record is
bound to its pool by a SHA-256 check over the pool id, a sequence number and the mark, so a record copied
from another pool reads as corrupt; two slots alternate so a torn write leaves the previous record; the
record is locked exclusively while a handle holds it; group and other permission bits are refused; a
record is never lowered through the API. Where the witness directory lives is checked twice: a witness
inside the pool directory is refused (`WitnessInsidePool`), and so is one on the pool's file system, the
same device by `st_dev` (`WitnessOnPoolFileSystem`; where that cannot be read, or on a platform other than
Unix, the witness is refused). **Not checked:** whether the witness's file system is rolled back together
with the pool's. A different device does not prove that: a witness on another partition or volume of the
same disk or container (APFS, LVM), on another btrfs subvolume, on another ZFS dataset under a recursive
snapshot, or on another disk of the same virtual machine, is accepted and is rolled back with the pool by
a snapshot or image of the whole (R9).

## 3. What was added in this milestone

* **Control.** `Endpoint::new` refuses a lane unless all four pools are witnessed
  (`TransportError::Unwitnessed`, naming the first such pool), before anything is claimed or read. The
  check sits after the existing checks of profile, purpose, provenance and distinct pools, and the rule
  that receive pools use a lease of 1. Unwitnessed endpoints remain available to test code only
  (`Endpoint::new_unwitnessed`, `#[cfg(test)]`), which keeps the protocol tests and the
  demonstrations of the restore attacks running. No message format, version or pool format changed.
* **Test instrumentation** (`#[cfg(test)]` only): a spend log of every position each party uses
  (`session::spend_log`), and a crash hook between the four pools of a resync (`resync::crash`).
* **Adversarial tests:** `crates/cybermesh-transport/src/session/adversary_tests.rs` (section 5).
* **Formal model:** two switches and three configurations in `formal/tla/` (section 4).

## 4. Formal results (TLA+)

The model (`formal-model.md`) gained `WitnessRollback` (a restore also rolls the witness back to its
floor at the time of the backup) and `WitnessFaults` (a witness fails and its party stops; a witness is
rolled back on its own and the party refuses or burns forward to the old floor; a crash falls between
the witness write and the cursor write). Both are off in the 46 earlier configurations, whose results
do not change.

| Config | Checks | Result |
|---|---|---|
| `startup_both_witness_rollback_auth` | the witness is rolled back with the pool | **violated** (`NoAuthReuse`), as expected: the limit R9 is real in the model too |
| `startup_both_witness_faults` | `Lease = 2`, loss, one restart that is a restore, a witness rolled back on its own, or a crash between the witness and cursor writes; either witness may fail at any time | **holds**: no authentication or pad reuse, no forgery, floor never below a cursor (3,982,632 distinct states, 551 s) |
| `startup_both_catchup_witness_faults` | the same with verify-first, bad-tag messages, catch-up and the receive gate | **holds** (2,898,376 distinct states, 441 s) |

What these add is limited, and `formal-model.md` says how. A failed witness and a witness rolled back
behind its pool only **stop** a party, which cannot by itself break an invariant: the checks show that a
party stopping at any point, with messages in flight, leaves its peer's guarantees intact. The other
branch (an old floor still at or above every cursor) is not reached in the model, because a floor rises
only when a cursor passes it. The crash between the two writes is modelled for the send pools. The two
`faults` configurations take over 3 minutes, so CI checks them in the weekly run, not on every pull
request. The model is bounded (3 slots, 3 messages) and is not derived from the code.

## 5. Adversarial tests (Units B and C)

`adversary_tests.rs` runs two parties on real pool files through the real protocol code. A schedule
mixes protocol steps with crashes, backups, restores of the pool files, witness faults, and a network
that drops, duplicates, reorders, replays, reflects, tampers with, type-confuses and partitions
messages. After **every** action an oracle checks:

1. **no party uses a position of a pool twice**, from the spend log, across restarts and restores;
2. no data is accepted that was not sealed by the peer, and nothing is accepted twice, across sessions;
3. a receiver's copy is never ahead of the sender's pool (supported modes only);
4. a refused resync changes nothing on disk.

At the end of a run the network is healed and the pair must recover (both sync, handshake, one record
each way) or, after a fatal witness fault, refuse to open. Two control modes break the assumptions on
purpose, and the oracle must find the reuse there; that shows it can see one.

**Random runs** (seeds 0 to 399 per mode, 160 actions each, send leases of 1, 8, 64, 100 and 1024
bytes in turn; `CM_ADVERSARY_RUNS=400 cargo test -p cybermesh-transport --release --lib
adversary_tests`, 2,076 s on a 14-core machine; the default test run uses 12 seeds per mode). A refused
handshake step keeps the endpoint it hands back (section 8):

| Mode | Runs | Actions | Restores | Crashes | Witness faults | Opens | Sessions | Records accepted | Reuse found | End of run |
|---|---|---|---|---|---|---|---|---|---|---|
| witnessed (supported) | 400 | 64,000 | 781 | 2,182 | 0 | 2,832 | 1,970 | 6,065 | **0** | all 400 recovered |
| witness faults | 400 | 64,000 | 470 | 2,262 | 432 | 2,120 | 919 | 2,938 | **0** | 317 refused (a party stopped), 83 recovered |
| control: unwitnessed pools | 400 | | | | | | | | 202 runs | expected: the oracle sees the reuse |
| control: witness restored with the pool | 400 | | | | | | | | 175 runs | expected: the oracle sees the reuse |

Opens count every time a party opened its pools. Before `HandshakeError`, when a refused handshake
step dropped the endpoint and the party reopened, the same seeds gave 3,206 opens with 1,968 sessions
(witnessed) and 2,334 opens with 915 sessions (witness faults), with no reuse either, and the second
control found reuse in 178 runs. Each open of a witnessed send pool burns up to one lease.

Sessions count every handshake that completed (the periodic heal steps included). In the supported
modes every refusal of a resync left the pool and witness files byte for byte unchanged. The controls do
not find reuse in every run because a run without a restore after material was used has nothing to
reuse.

**Written-out scenarios** (each ends in a recovery or a refusal, with the oracle after every action):

| Scenario (Unit C) | Test | Outcome |
|---|---|---|
| A restored node and an unchanged peer, for each lease | `a_restored_party_and_an_unchanged_peer_recover_without_reuse` | recovers, no reuse |
| Both restored from different moments | `both_parties_restored_from_different_moments_recover_without_reuse` | recovers, no reuse |
| Both restored to the same moment | `both_parties_restored_to_the_same_moment_recover_without_reuse_only_while_the_witness_is_not_restored` | recovers, no reuse; with unwitnessed pools or a restored witness the reuse is found |
| A restore during a partition | `a_restore_during_a_partition_recovers_without_reuse` | recovers, no reuse |
| Interrupted durable updates: a resync stopped after each of its four pools; a catch-up stopped after each of its three steps | `an_interrupted_resync_leaves_nothing_reusable_and_the_pair_recovers`, `an_interrupted_catch_up_leaves_nothing_reusable_and_the_pair_recovers` | recovers, no reuse |
| Duplicated, delayed, reordered, reflected, tampered and type-confused messages | `duplicated_delayed_reordered_reflected_and_tampered_messages_never_cause_reuse` | refused, then recovers; no reuse |
| Repeated crashes of either side during a sync | `repeated_crashes_during_synchronisation_never_reuse_material` | recovers, no reuse |
| Unavailable or inconsistent witness: missing, corrupt, another pool's record, readable by others, behind its pool | `every_witness_fault_stops_the_party_and_nothing_is_used` | **refuses** to open; nothing used; the pair does not recover |
| Replay of all historical traffic after restores | `replaying_historical_traffic_after_restores_accepts_nothing_twice` | refused, then recovers; nothing accepted twice |
| A witness restored together with its pool | the control mode and the same-moment scenario above | **reuse**: the unsupported case (R9) |

Inconclusive: none of the scenarios above. What the runs do not cover is listed in section 8.

## 6. Peer synchronisation (Unit B)

| Situation | Behaviour | Evidence |
|---|---|---|
| Divergence after loss (sender ahead) | catch-up from the next hello, within `CatchUp` bounds; otherwise resync | `catch_up_tests`, random runs |
| Peer behind (a restored peer, or a replay) | refused, nothing changed; the restored peer heals by its own resync | `a_restored_side_that_speaks_first_*`, `a_replayed_response_names_spent_material_and_is_stale` |
| Replay of any earlier message, also after restores | refused; nothing accepted twice | `replaying_historical_traffic_after_restores_accepts_nothing_twice`, random runs |
| Reordering, duplication, delay | refused or ignored; a session ends at the first out-of-order record | `duplicated_delayed_reordered_reflected_and_tampered_messages_never_cause_reuse`, random runs |
| Interrupted resync (a crash after any of the four pools) | the burned part stays burned; reopen and resync heal | `an_interrupted_resync_leaves_nothing_reusable_and_the_pair_recovers` |
| Interrupted catch-up (after each of its three steps) | as above | `an_interrupted_catch_up_leaves_nothing_reusable_and_the_pair_recovers`, `a_crash_at_any_step_of_a_catch_up_*` |
| Repeated crashes of either side during a sync | no reuse; the pair recovers | `repeated_crashes_during_synchronisation_never_reuse_material` |
| Partition, asymmetric connectivity, restore while partitioned | no reuse; the pair recovers when the network heals | `a_restore_during_a_partition_recovers_without_reuse`, random runs |
| Stale state (a response to an old request, an old hello) | refused (`SyncNotRequested`, `SyncStale`, `OutOfStep`) | `resync::tests`, random runs |
| Concurrent use of one lane | a second endpoint fails before anything is spent | `lane_tests` |

**When the parties cannot reconcile** (every case changes nothing, or burns forward only):

| Refusal | Meaning | What to do |
|---|---|---|
| `NotSynced` | the endpoint has not applied a fresh sync response since it was opened or since a handshake on it failed, or a rollback was seen | `sync_request`, have the peer answer, `resync` |
| `SyncStale`, `SyncNotRequested`, `SyncAuthentication`, `BadSync` | an old, unrequested, forged or malformed sync message | nothing; ask again |
| `ResyncExceedsPolicy`, `CatchUpExceedsPolicy`, `CatchUpBudget` | the peer is further ahead than the caller allows | raise the bound deliberately after finding out why, or retire the lane |
| `ResyncExceedsPool` | the peer names a position beyond this side's copy: a replenishment not made here, or a faulty peer | replenish to match the peer, or retire the lane |
| `Misaligned` | cursors that no honest sequence of messages produces | retire the lane |
| `OutOfStep` | the peer is behind (restored) or a hello is out of bounds | the side that is behind resyncs |
| `Unwitnessed`, an entropy `Witness` error, `WitnessBehind` | restore safety cannot be established | retire the lane (section 7) |
| `KeyExhausted`, `Exhausted` | the lane is used up | replenish both sides |

Tested refusals: `a_cold_endpoint_cannot_start_or_accept_a_handshake_until_it_has_synced` (a party
whose peer never answers can neither start nor accept),
`a_genuine_message_further_ahead_than_the_policy_is_refused_until_it_is_raised`,
`catch_ups_past_the_budget_are_refused_and_change_nothing`, `malformed_sync_messages_are_refused`,
`forged_and_tampered_messages_burn_nothing` and `every_witness_fault_stops_the_party_and_nothing_is_used`.
In the adversarial runs every refused resync is checked to leave the pool files unchanged.

## 7. Recovery procedures

* **Restart.** Reopen the four pools with their witness and build the endpoint; it is unsynced. Ask the
  peer (`sync_request`, the peer's `sync_response`, `resync`). The peer's `max_burn` must allow at least
  one lease of each send pool, which the restart burns.
* **A refused handshake step.** The `HandshakeError` holds the endpoint, unsynced: take it back
  (`into_endpoint`), have the peer answer a sync (`sync_request`, `sync_response`, `resync`) and try
  again. Do not reopen the pools for this: a reopen burns up to one lease of each send pool.
* **Pool directory restored from a backup, witness intact.** The same as a restart. `restore_detected`
  reports it; find out why it happened. Nothing that was used is offered again.
* **Witness missing, corrupt, unreadable, too widely readable, or behind its pool.** The pools refuse
  to open. **Do not recreate or edit the record**: that is the rollback the witness exists to catch.
  Retire the lane on both sides (`Pool::discard_rest` on each of the four pools, or delete them) and
  provision a new one. There is no supported way to resume a lane whose witness is lost.
* **A whole-machine, disk-image or virtual-machine rollback, or any restore that may have reached the
  witness.** The code cannot detect it. Treat every pool on that machine as compromised: retire the
  lanes on both sides and provision new material.
* **Peer further ahead than the bounds.** Refused with nothing changed. Raise `max_burn` or the
  catch-up bounds only after finding the cause; otherwise retire the lane.

## 8. Findings, remaining limits and inconclusive results

* **Witness independence is an assumption the code cannot check (R9).** With the file witness, a
  rollback of the volume or image that holds it brings back used material, and the reuse is real (the
  control in section 5 and the `rollback` configurations find it). Closing #1 needs a witness that such
  a rollback cannot reach (hardware counter or remote log), which does not exist here.
* **Availability: a refused handshake message dropped the endpoint (fixed since).** The four
  handshake steps took the endpoint by value and did not return it on an error. The application had
  to reopen the pools, a reopen burns up to one lease of each send pool, and an unauthenticated
  message (a forged or early hello, or a forged reply) could cause it. Each step now hands the
  endpoint back in a `HandshakeError`, **unsynced** whatever the failure, so nothing is reopened.
  The next attempt still needs a fresh sync response from the peer, so a forged handshake message
  can be tried against one endpoint once per sync the peer answers, as before (`design-catch-up.md`,
  sections 5 and 7). This is not a cap on verification attempts: forged sync responses are not
  limited (`authentication.md`). Evidence, in `session::refusal_tests`:
  * each step hands back the endpoint it held, unsynced and still holding its pools, for the failures
    tested: `Authentication` (a forged hello, reply and finished message), `NotSynced`, `BadEndpoint`,
    `Malformed` and `WrongSession`;
  * a second attempt on it is refused as `NotSynced` before the message is read;
  * a forged hello, reply or finished message leaves the pool files unchanged;
  * a reopen of the same pools burns more than 0 and at most one lease of each send pool.

  With the unsync removed from `HandshakeError::new` by hand, 5 of the 8 tests in
  `session::refusal_tests` fail; with the tests added later in this section, 12 of 16 fail (the four
  that pass test a reopen, an unsynced start, the claims held, and the oracle itself).

  In `adversary_tests`, the random runs of section 5 keep the endpoint handed back after every
  refusal and check that it is unsynced; with the unsync removed from `HandshakeError` by hand, runs
  of 60 seeds failed on that check in both modes (first at seed 4 with witness faults, 16 without).
  `an_endpoint_kept_after_a_catch_up_fails_part_way_recovers_without_reuse` keeps the endpoint after
  a failure at each step of a catch-up, after material was burned or spent, and checks recovery with
  the spend-log oracle. Each other refusal of a handshake step is tested on a kept endpoint too, with
  the same oracle (`session/refusal_tests.rs`): `Downgrade` and `OutOfStep` at `Responder::accept` and
  `Initiator::finish`, `CatchUpExceedsPolicy` at both, `CatchUpBudget`, exhaustion of a send pool at
  `Initiator::start` and of a receive pool at `Responder::accept`, and exhaustion at `Initiator::finish`
  after the responder's hello was spent. Each checks that the endpoint comes back unsynced with its
  pools, that the refused step spent nothing (in memory and on disk) except what that last test
  expects, that the same message is then refused as `NotSynced`, and that after a fresh sync the pair
  goes on with no position used twice. With the unsync removed from `HandshakeError::new` by hand, all
  seven fail. A further test checks that the oracle catches a position used twice by one party.

  The TLA+ model needs no change. A refused message changes nothing there and the party stays synced,
  which allows more than the code. A step that fails after spending (`Responder::accept` at its own
  hello's slot, `Initiator::finish` at the finished message's slot) is the model receiving a message
  and never answering. A failure between the two burns of a catch-up has no TLA+ counterpart; the
  Tamarin argument for failures part way through a step covers it (`proofs-tamarin.md`).
* **Unwitnessed pools are test-only.** `Witnessing::Unwitnessed`, and `FileWitness::open_on_pool_file_system`
  (a witness that may share its pool's file system), exist only in the crate's own tests and with the
  `unprotected-pools` feature of `cybermesh-entropy`, which only the dev-dependencies of
  `cybermesh-entropy`, `cybermesh-transport` and `cybermesh-trust` turn on; a crate that leaves it off
  cannot name either (checked by building a crate outside the workspace that tries). CI runs the tests
  with `--all-features`, so the feature is on there. A plain `Pool` handle is still not stopped by an
  endpoint's claim (section 2, R7).
* **Bounds.** The random runs are bounded (two parties, one lane, pools of 64 KiB and 16 KiB, a fixed
  number of actions); the TLA+ model is bounded (3 slots, 3 messages). Neither is a proof.
* **The model is not the code.** The TLA+ switches model the design; the code is checked by its tests.
* **Not modelled in Tamarin.** The witness is not in the Tamarin model; its restore configuration is
  unwitnessed and its `restore_both_reuse_pad` lemma ran out of memory (`proofs-tamarin.md`).
* **Power loss.** Durability rests on the platform's `fsync`; no test cuts power.

## 9. What an independent review would need to check

The questions are in `review-pad-consumption.md`, section 6, the review package for #1 and #2 (Part B
of `review.md`), with the code each one concerns. They include the six this section listed before:
the supported scenarios and refusals (question 1), the order of witness, cursor and bytes and the burn
at open (2), the logged sites the oracle reads (5), every failing handshake step handing its endpoint
back unsynced (8), the TLA+ switches against the code (12), and a witness that a rollback cannot reach
(13).

## 10. Classification

Unchanged: #1 and #2 stay **Critical** and open. Recommended for a reviewer's decision, not applied:

* **#1:** the transport now fails closed on unwitnessed pools and on every witness fault it can detect;
  what remains is a rollback that reaches the witness, or a witness that is not independent of the
  pool. Closing it needs a witness with a real independence guarantee and an independent review of
  the witness ordering.
* **#2:** no reuse was found in any of the synchronisation scenarios above, and every disagreement
  ends in a burn forward or a refusal. What remains is availability (no agreement on what was lost;
  a refused handshake costs a resync) and an independent review. A reviewer could consider lowering
  its severity once the review has taken place; this ledger does not.
