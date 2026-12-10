# Trust Fabric: formal model of pool use and resynchronisation

Status: experimental. A TLA+ model checked with TLC over a **small bounded state space**. It is a
model of the protocol as written in `transport-protocol.md`, **not** of the Rust code, and it is
**not a proof**: a pass means no violation was found within the bounds, a counterexample is a
concrete trace. It covers pool cursors, records, hello-style messages and the authenticated sync
message. It does **not** model the handshake's transcript binding, the key schedule inside a
session, timing, or cryptography (the MAC is ideal, see below). Issue #3 in `known-issues.md`
(no composable security proof, no machine-checked model of the whole handshake) stays open.

The nonce challenge described below is **implemented** in `cybermesh-transport` (`SyncRequest`,
`sync_response`, `resync`). The implementation was written from the model's description and checked by
its own tests; **the model was not re-derived from the code**, so the two can drift.

Files: `formal/tla/TrustFabricResync.tla`, forty-nine `.cfg` files, and `formal/tla/run.sh`, which runs
every configuration and checks each gives the **expected** result (needs Java and `tla2tools.jar`).
The checked tool is TLC 2.19 from the tlaplus v1.7.4 release, `tla2tools.jar` with SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`.

```sh
TLA2TOOLS=/path/to/tla2tools.jar formal/tla/run.sh            # all configurations
TLA2TOOLS=/path/to/tla2tools.jar formal/tla/run.sh --fast     # without the slow ones, as CI does on pull requests
TLA2TOOLS=/path/to/tla2tools.jar formal/tla/run.sh safe       # only the named ones
```

## Checked in CI

The workflow `.github/workflows/tla.yml` runs on changes to `formal/tla/**` and to itself. It uses
Temurin Java 21, downloads `tla2tools.jar` from the v1.7.4 release, checks its digests, and runs
`formal/tla/run.sh --fast`. A configuration whose result differs from the expected one, and a `.cfg`
file that `run.sh` does not list, fail the job.

**Jar digest.** The v1.7.4 release predates GitHub's per-asset digests: the release API gives no
digest for `tla2tools.jar`. Its release notes list a SHA-1, `bee4a54f3ee3d4afc347c3240ec2d9e93b075104`,
and the downloaded file matches it. The SHA-256 above was computed from that same download, so it
pins the file but is not an upstream-published value. The workflow checks both. (The newer v1.8.0
release does carry a SHA-256 digest; moving to it means re-running every configuration.)

**Configurations left out of the per-PR run (four of 49).** The per-PR run checks 45 of the 49
configurations. The four left out are exhaustive "holds" checks that take more than 3 minutes on a
14-core machine: `junk_verify_first` (410 s) and `catchup_safe` (470 s), measured idle, and
`startup_both_witness_faults` (551 s) and `startup_both_catchup_witness_faults` (441 s), measured
while other jobs shared the machine. They are the `SLOW` list in `run.sh`. The weekly scheduled run of
the same workflow, and a manual `workflow_dispatch`, check all 49 configurations with a 240-minute
limit. A "no violation" result needs the whole space, so a part of it is not a result.

The slowest configurations that stay in the per-PR run, measured on the same machine one after
another: `safe` 47 s, `startup_both_loss_pad` 172 s, `startup_both_catchup_loss_pad` 178 s,
`startup_both_witness_loss` 50 s, `startup_both_witness_lease2_loss` 64 s,
`startup_both_witness_keepflag` 36 s, `startup_both_witness_bothrestored` 91 s,
`startup_both_catchup_witness_loss` 44 s and `startup_both_catchup_witness_bothrestored` 72 s. A
hosted runner has 4 vCPUs and is expected to be 3 to 5 times slower, so the per-PR job has a
90-minute limit. Its first hosted run, on PR #100, took 51 minutes for 44 configurations. A local run
of `run.sh --fast` on the 14-core machine, with the 45 configurations of PR #103, took 918 s.

## What is modelled

Two parties, A and B. Each holds four cursors counted in **slots** (one slot is one use of
authentication material, 32 bytes, or one encryption pad): its own send-authentication and
send-encryption cursors, and its copies of the peer's two. Actions: send a record (spends one
authentication and one encryption slot), send a hello (authentication only, **spent before the sender
knows whether the peer's cursors agree**), send a sync message (one authentication slot, cursors
reported after spending), deliver any message ever sent (delivery does not remove it, so replay is free),
lose a message, take a backup and restore one party from it, and an adversary that builds a sync
message of its own choosing.

The MAC is **ideal**: a message verifies only if an honest party made it for exactly that content, with
**one assumption added**: the adversary can forge for any slot whose key and pad were used for two
different messages. That is the weakest form of the one-time-MAC reuse failure and it is an
assumption of the model, not something it derives. A receiver accepts a record or hello only if its
offsets equal its copies; it accepts a sync message only if the message's slot is not below its copy
(otherwise stale), and then burns each of its four cursors forward to the larger value.

## What was checked, and the result

| Config | Bounds | Property | Result |
|---|---|---|---|
| `safe` | no restore; sync authenticated | no slot reused (authentication and encryption), no forgery accepted, no copy of a peer's cursor ahead of the peer's own | **holds** (133,033 states, depth 13) |
| `unauth` / `unauth_overrun` | the sync message has no MAC (the design before #65) | no forgery accepted; no cursor overrun | **violated**: a forged sync burns the receiver's copy past the sender's own cursor, 3 steps |
| `restore` / `restore_pad` | one restore from an earlier backup | no authentication slot reused; no encryption pad reused | **violated**: a party that sends, is restored, and sends again reuses both |
| `discipline` / `discipline_pad` | as above, but a restored party sends nothing until it has **applied a peer sync** | same | **violated**, see the finding below |
| `instep_discipline` / `_pad` | as `discipline`, restore only when the peer has seen everything the party sent, no loss, `MaxSends = 3` | same | **violated**: the stale-sync finding below, without any loss involved |
| `fresh_instep_discipline` | as above, **plus a nonce challenge** (a sync is accepted only as the answer to a nonce the receiver chose after restarting) | no slot reuse, no forgery | **holds** (316,665 states, depth 14) |
| `fresh_instep_nodiscipline` | nonce challenge, but a restored party may send before it has synced | same | **violated**: the restored party speaks first |
| `fresh_discipline` | nonce challenge, restore allowed while a message of the party's is lost or in flight | same | **violated**: see "What freshness does not fix" |
| `fresh_safe`, `fresh_reach`, `fresh_instep_recovers` | nonce challenge, no restore / recovery reachability | holds / reachable | as expected |
| `reach` | no restore | "lose a message, apply a sync, end in step" is reachable | reachable (the property is expected to be violated, which shows the healing state exists) |

The bounds are `MaxC = 3` slots per pool and `MaxSends = 4` messages, one restore. TLC finishes the
safe configuration; the others stop at the first violation, so they say a violation exists, not that
no other kind does. The "no overrun" property is violated by any restore (a restored sender is behind
its peer's copy), so it is not asserted in the restore configurations.

## Finding: a stale genuine sync lifts the restore precaution without healing

`known-issues.md` says a restored party should **apply the peer's sync message first**. The model
gives a concrete counterexample to the procedure being enough: B restored from an earlier backup applies
A's sync message that A made **before** B's later traffic. The message is genuine, and its slot is
unspent on B's side (B's copy was rolled back too), so B accepts it. Its cursors are old, so it burns
nothing past what B had already used, and B's next message reuses encryption and authentication
slots.

The Rust code does the same. `a_stale_genuine_sync_is_accepted_by_a_restored_side_and_does_not_heal_it`
(`cybermesh-transport`, `resync/tests.rs`) makes the responder's sync message while the pair is
fresh, runs a session, restores the initiator and applies that message: it is accepted and the
initiator's send cursors stay behind what it had already used. The cause is that the message
authenticates the sender's cursors but **not that they are current**, and the stale check only
compares the message's offset with the receiver's own (possibly rolled-back) copy. An attacker who
replays an old message from the peer, or an ordinary delay, produces the same state. **This is not
fixed in code here.** An earlier version of this page, and the register, said a fix needs a counter a
restore cannot roll back. **That was too strong**, and is corrected: the model shows that a **nonce
challenge** closes this particular hole (next section).

The discipline configurations also assume an oracle that tells a party it was restored. The real
code has none, so even the procedure that the model shows to be insufficient cannot be followed
reliably.

## The fix: a nonce challenge (implemented in `cybermesh-transport`)

A party about to resynchronise picks a fresh random **nonce** (public, needs uniqueness, not secrecy)
and sends it; the peer's sync message covers the nonce in its one-time tag; the requester accepts
only a message that echoes the nonce it is waiting for, and forgets the nonce when it restarts. An old
genuine message cannot match a nonce chosen after the restore. Under the bounds above, with the nonce,
a restore from an in-step state, no loss, and a restored party that sends nothing until it has
applied a fresh sync, **no slot is reused and no forgery is accepted** (`fresh_instep_discipline`,
exhaustive for those bounds). Removing the nonce (`instep_discipline`) or the discipline
(`fresh_instep_nodiscipline`) each brings a violation back, so both are needed.

Because the discipline here is "send nothing until a fresh sync has been applied", a party would run
the request and response **at every start**, before any record, hello or sync of its own, so that it
needs no way of knowing it was restored. The model gives a restored party an oracle (it is
quarantined by the restore action); the start-up rule above is the proposal for removing the oracle and
**is not itself modelled**: how two parties that both restart and both wait for the other are
sequenced is not settled.

### What freshness does not fix

* **A message of the restored party's that was lost or still in flight.** Its slot was used and seen on
  the wire, but the peer never accepted it, so the peer's copy cannot tell the restored party. It reuses
  that slot after the restore (`fresh_discipline`). No message exchange can fix this: it needs durable
  local state the restore cannot undo, which is the open part of #1.
* **Both parties restored to the same moment.** Both give old cursors; nothing differs.
* **Nonce uniqueness is an assumption.** Restoring a whole virtual machine can also restore the random
  number generator's state and a nonce already chosen; the model assumes the restart gives a new,
  never-used nonce.
* **A restored party's first attempt before it knows** (a hello made from reused material) is now
  refused by the endpoint's start-up gate; a sync **response** made before it knows is still allowed
  (see below).
* **A forged request** makes the peer spend 32 authentication bytes: a small denial of service that needs
  a rate limit or a policy.

Bounds for the restore pair: `MaxSends = 3`, `MaxNonce = 2`, no loss; with four messages the search did
not finish in the time given to it (about 2.1 million states and a growing queue), so it is a bound, not a
proof for larger ones.

## Start-up sequencing: a rule that needs no oracle (modelled and implemented in the transport)

The restore configurations above give a restored party an oracle: the restore action quarantines it. The
real code has none, so the rule has to apply to **every start**: a party sends no record and no hello
until it has applied a fresh response to a request of its own. The model (`Startup = TRUE`: both parties
start quarantined) asks how the first response can then be produced.

| Config | What is checked | Result |
|---|---|---|
| `startup_none_cold` | nobody may answer a request while quarantined | **deadlock**: both parties request, nobody answers, and the pair is stuck (7 states in all) |
| `startup_both_cold`, `startup_responder_cold` | a quarantined party may answer (both parties, or only the responder) | the pair comes out of its quarantine (the property `NeverSequenced` is violated, which is the reachability we want) |
| `startup_both_safe`, `startup_responder_safe` | as above, one restore from an in-step state, no loss | no pad reused and no forgery accepted: **holds**, exhaustive (32,539 and 10,969 states) |
| `startup_both_hygiene`, `startup_responder_hygiene` | the same, but asking that no authentication slot is reused | **violated**: see below |
| `startup_both_recovers` | a restored party can recover | reachable |
| `startup_both_gaterecv_safe` | the endpoint also refuses to receive data while unsynced (`GateRecv`); one in-step restore, no loss | no pad reused and no forgery accepted: **holds**, exhaustive (20,539 distinct states) |
| `startup_both_gaterecv_cold`, `_recovers` | the same rule: the pair still comes out of quarantine, and a restored party still recovers | reachable (`NeverSequenced`, `NotRecovered` violated, as wanted) |
| `startup_both_keepflag_pad`, `_forgery` | a restore that does **not** clear the flag (`RestartOnRestore = FALSE`): the endpoint kept in memory across a disk rollback | **pad reuse is possible** (`NoPadReuse` violated); no forgery accepted in the bound (exhaustive, 40,525 distinct states) |
| `startup_both_loss_auth` | a message lost or in flight at the restore, with the start-up rule | **violated** (`NoAuthReuse`): the rule alone does not cover loss |
| `startup_both_loss_forgery` | the same, asking that no forgery is accepted | **violated** (`NoForgery`): a counterexample exists, so loss still allows a forgery |
| `startup_both_loss_pad` | the same, asking that no pad is reused | no violation found at `MaxSends = 2` (894,379 distinct states, exhaustive at that bound). At `MaxSends = 3` the search did not finish: it was stopped after about 5 hours at 30 million distinct states with 11 million still queued. **Not shown for larger bounds.** |

**What this says.** A rule that lets nobody answer while quarantined deadlocks two parties that start together, so
somebody has to answer. Letting a quarantined party answer has a price: a restored party that answers
uses a slot it used before the restore. In the model that is **harmless** (a hygiene failure, not a
break): the peer was in step with the restored party at the restore, so it already spent that slot, and a
message at a spent slot is refused as stale; a quarantined party sends no record, so no pad is reused. The
trace is short: the responder answers during the cold start, is restored, then answers a request made
by anyone (the nonce is public) and reuses slot 0. A role-based tie-break (only the responder may answer
while quarantined) is enough to break the symmetry and exposes one party's answers instead of both.

**What this does not show.**
* **A message lost or in flight at the restore.** The reused slot may then be unspent at the peer, and a
  forgery at that slot becomes possible. The first start-up configurations require an in-step restore and no
  loss. With loss and the start-up rule (`startup_both_loss_*`), the model still finds an authentication-slot
  reuse and a forgery, so the rule does not remove the need for durable local state (known issue #1).
  The pad-reuse check at the smaller bound found nothing, which is not evidence for larger bounds.
* **An endpoint kept in memory across a disk rollback keeps its flag.** The model with a restore that
  does not clear the flag (`startup_both_keepflag_pad`) reuses a pad. The code's flag is in memory only, so
  this is a real case: the rule protects restarts and restores that recreate the endpoint, not a rollback
  under a live process.
* **The code enforces the rule at the handshake, not at the model's granularity.** An `Endpoint` is
  unsynced when opened; `Initiator::start` and `Responder::accept` return `NotSynced` until
  `resync` has applied a fresh response to a request of its own (`is_synced`). Answering is allowed
  while unsynced, as the `startup_*_safe` configurations require. The flag is in memory only. **The
  model was not re-derived from this code**: the code was checked by tests (a cold endpoint cannot
  start or accept; two cold parties start up together and then talk; a restored party cannot make
  the hello that reuses material; four mutations, each caught), not by the model. Nothing stops a
  caller from using the pools without the `Endpoint` (for example `Pool::reserve` directly), and a
  caller that never restarts the process after a restore (an `Endpoint` kept in memory across a
  disk rollback) keeps its flag. The rule is only as good as "opening an endpoint is every start".
* Bounds as before: `MaxSends = 3`, `MaxNonce = 2`, one restore. Both parties restored to the same moment
  is not modelled and is still not detected.

## A restore witness (`design-restore-witness.md`)

The design keeps, outside the restored files, a per-pool **floor** that is raised before a cursor advances;
a restore burns the cursors forward to it. The model (`Witness = TRUE`) represents this as one atomic step:
every cursor change raises the party's floor (to the next multiple of `Lease`, capped at the pool size) and
a restore sets each cursor to the larger of the backup and the floor. The floor itself is never rolled back.

| Config | What is checked | Result |
|---|---|---|
| `startup_both_witness_loss` | message loss allowed, one restore, no in-step condition (the case that fails without the witness): no auth reuse, no pad reuse, no forgery, floor never below a cursor | **holds**, exhaustive (223,227 distinct states) |
| `startup_both_witness_lease2_loss` | the same with `Lease = 2` (a restart burns more) | **holds**, exhaustive (279,367 distinct states) |
| `startup_both_witness_keepflag` | the same, with the endpoint kept in memory across the rollback (the flag is not cleared) | **holds**, exhaustive (149,515 distinct states) |
| `startup_both_witness_bothrestored` | both parties may each be restored (`MaxRestores = 2`), loss allowed | **holds**, exhaustive (382,531 distinct states) |
| `startup_both_witness_recovers` | the pair still recovers after a restore (no loss, in-step) | reachable |

A control without the witness and with two restores did not finish: stopped after 20 minutes at 11.5 million
distinct states with no result, so it is not recorded as a check.

**What this shows, and what it does not.** With the witness the restore never moves a cursor backwards, so
the loss cases that fail without it do not occur in the model. That is close to true by construction: the
check confirms the witness composes with the nonce challenge, the start-up gate and resync in the model's
protocol, and that a larger lease only burns more. It is **not** evidence about a real witness. Not modelled:
a crash between the witness write and the cursor write (covered in the code by a crash-injection test), a
witness that is rolled back with the pool or that lies, the witness being unavailable, and how the code
detects a rollback under a live process (by the handle's own memory of its cursor). The next subsection
adds the crash between the two writes, a witness rolled back with the pool, and an unavailable witness;
a lying witness and the detection of a live rollback stay unmodelled. The model was written before the code and was not
re-derived from it. The bounds are the same small ones (3 slots, 3 messages,
two nonces).

### Witness rollback and witness faults (`evidence-pad-consumption.md`)

Two switches, both off in every other configuration. `WitnessRollback`: a restore also rolls the witness
back to its floor at the time of the backup, as a whole-disk or virtual-machine rollback does to a file
witness. `WitnessFaults`: a witness may fail at any time and its party stops for good (`WitnessFail`, as
`Pool::open` refuses a missing, corrupt, unreadable or busy record); the witness alone may be rolled
back to its floor at the last backup, and the party restarts (`WitnessBehind`); and a crash may fall
between the witness write and the cursor write of a send reservation, followed by a restart that burns
to the floor (`RaiseOnly`). `WitnessBehind` and `RaiseOnly` are restarts and count against
`MaxRestores`.

| Config | What is checked | Result |
|---|---|---|
| `startup_both_witness_rollback_auth` | the witness is rolled back with the pool (outside the design's assumption), loss, one restore: no auth reuse | **violated**, as expected, within a few hundred states: the model finds the reuse that such a rollback causes |
| `startup_both_witness_faults` | `Lease = 2`, loss, one restart (a restore, a witness rolled back on its own, or a crash between the two writes), and either witness may fail at any time: no auth reuse, no pad reuse, no forgery, floor never below a cursor | **holds**, exhaustive (3,982,632 distinct states) |
| `startup_both_catchup_witness_faults` | the same with verify-first, bad-tag messages, catch-up and the receive gate | **holds**, exhaustive (2,898,376 distinct states) |

**What this shows, and what it does not.** `WitnessFail` and the refusal of `WitnessBehind` only stop a
party, so they cannot break an invariant by themselves; the check shows that a party stopping at any
point, with messages in flight and its peer going on, leaves the other guarantees intact. The other
branch of `WitnessBehind`, burning forward to an old floor that is still at or above every cursor, is
not reached: a floor rises only when a cursor passes it, so a floor that differs from the one at the
backup was raised by a cursor now past the old one. `RaiseOnly` covers the send pools only, the case the
entropy test `a_crash_after_the_witness_write_burns_and_is_not_called_a_restore` covers in the code. The
rollback configuration shows that the limit of a file witness is real in the model as well as in the
code. The bounds are the same small ones.

## Verify before consuming, and catching up from a hello (`design-peer-sync.md`)

The code implements verify-before-consuming and catching up from a hello (`design-catch-up.md`). The
code was checked by its tests, not derived from the model. Three switches were
added: `VerifyFirst` (a receiver spends nothing on a message that does not verify), `Junk` (the adversary
delivers messages with the right offsets and a bad tag) and `CatchUp` (a receiver that is not quarantined
accepts an authentic hello that is ahead of it and moves its copies up to it).

| Config | What is checked | Result |
|---|---|---|
| `junk_consume_first` | today's order (spend, then verify) with bad-tag messages, no restore: is a receiver ever ahead of its sender? | **violated**: one bad message does it |
| `junk_verify_first` | the same with verify-first: no auth reuse, no pad reuse, no forgery, receiver never ahead | **holds**, exhaustive (1,060,427 distinct states, 4 messages) |
| `catchup_safe` | verify-first and catch-up, message loss, no restore: the same four properties | **holds**, exhaustive (1,302,943 distinct states, 4 messages) |
| `catchup_heals` | after a loss, a hello alone brings the pair back in step with no sync | reachable |
| `startup_both_catchup_safe` | with the start-up rule and an in-step restore: no pad reuse, no forgery | **holds**, exhaustive (20,539 distinct states) |
| `startup_both_catchup_witness_loss` | witnessed, loss, one restore: the same, plus no auth reuse and the floor bound | **holds**, exhaustive (158,091 distinct states) |
| `startup_both_catchup_witness_bothrestored` | the same, both parties may be restored | **holds**, exhaustive (276,603 distinct states) |
| `startup_both_catchup_loss_pad` | **unwitnessed**, loss and a restore: no pad reuse | **holds** at `MaxSends = 2` (892,069 distinct states); larger bounds were not run |
| `startup_both_catchup_loss_forgery` | the same: no forgery | **violated**, as without catch-up: catch-up does not repair an unwitnessed restore |

**Limits.** "Never ahead" holds trivially for the bad-message step under verify-first, since that step then
changes nothing; the content of the check is that no other step, catch-up included, breaks it. The model
does not distinguish a finished message from a hello, so it lets a finished message carry a catch-up that
the design does not. The MAC is ideal: repeated forgery attempts against one unspent key, which
verify-first allows, add to the forgery bound and are not modelled. `max_burn`, the catch-up bounds and lanes
are not modelled. "Reachable" shows that healing can happen, not that it always does.

## What this does not show

* The model is not the code: the code was checked against the finding by a test, not by the model.
* Bounded: 3 slots, 4 messages, one restore. Larger bounds were not run.
* The handshake's transcript binding, the encryption of records, and cryptographic security of the MAC
  are not modelled here. The MAC's forgery bound over all checks of one direction is proved separately
  in Lean, for a model of its own (`proofs-lean.md`), and the handshake and records are modelled
  symbolically in Tamarin (`proofs-tamarin.md`). The sync check against a **role** (reflection) is not
  modelled here either.
* Adversary-injected records and hellos are modelled only as messages with a bad tag (the `junk_*` and
  `*catchup*` configurations); forgeries that verify are modelled only for sync messages.
* Properties checked are safety properties. No liveness property (that resync terminates, or that the
  pair always recovers) was checked.
* Mutation checking of the model was limited to switching the MAC off and the restore on; removing the
  stale check, for instance, was not tried.
