# Design: catching up from the hello (known issue #2, step 4)

Status: **implemented in `cybermesh-transport`, for endpoints whose four pools are witnessed (section
3).** Experimental, unaudited. The claims rest on tests, including a crash injected at each step and a
randomised run, and on one review made during development (section 11), not on a model of the code or
an outside review. This is step 4 of `design-peer-sync.md` (section 7). It relies on verify-before-consuming (section 2 there) and on
authentication slots (`design-auth-slots.md`), both implemented. Catch-up is part of the bounded TLA+
model (`formal-model.md`), which lets a party send a hello at any time and so also covers starting
again after giving up; the bounds and the budget are not modelled. Nothing here closes known issue #2
or changes its status.

## 1. The gap

A handshake works only if each receiver's copies of the peer's send pools stand exactly where the
peer's hello says they do. Any message lost leaves the **sender** ahead (verify-before-consuming made
sure a receiver is never ahead of an honest sender). Today:

1. **The receiver refuses** a hello that is ahead (`OutOfStep`), and the only cure is a resync: a
   request and a response that the application runs.
2. **A handshake that failed or was given up dropped the endpoint.** `Initiator::start`,
   `Responder::accept` and both `finish` calls took the `Endpoint` by value, and nothing gave it back
   on an error or a timeout. The application reopened the pools, and the start-up rule then required a
   resync before the next handshake. A lost hello therefore cost a resync even where the next hello
   could have healed it. Giving up now hands the endpoint back (section 5), and so does a failure,
   unsynced.

Only a session gives its endpoint back (`Session::into_endpoint`), with its synced state.

## 2. The rule

The hello already names the sender's offsets inside authenticated bytes. A receiver follows it:

```text
on a hello naming offsets (a, e), receive pools at cursors (ra, re), bounds (max_step, budget):
  1. a not on a slot boundary, or e not on a word:           Malformed      (nothing read)
  2. a < ra or e < re:                                         OutOfStep      (nothing read)
  3. a + 32 or e past the receiver's committed material:     ResyncExceedsPool
  4. read the slot at a without spending it, verify the hello: Authentication (nothing changed)
  5. a - ra or e - re over max_step:                           CatchUpExceedsPolicy
     (a - ra) + (e - re) over what is left of the budget:      CatchUpBudget
  6. burn the receive authentication pool to a, the receive encryption pool to e;
     the encryption cursor must then be e:                       OutOfStep
  7. spend the slot at a (it must be the slot that was checked) and verify again, as today
```

It applies to both hellos: `Responder::accept` follows the initiator's offsets for the pools that run
from initiator to responder, and `Initiator::finish` follows the responder's offsets for the other
direction. One handshake therefore heals both directions. The finished message and records are not
followed: a record must arrive in order, and a lost one still ends the session (as in
`design-peer-sync.md`, section 8).

Steps 1 to 4 change nothing, so a forged or stale hello costs the receiver nothing, as today.
Step 5 comes after verification so that a refusal on policy is known to come from the peer: it reports
where the genuine peer is.

No message format changes, and no version changes. A peer built before this change still refuses a
hello that is ahead and needs a resync. A peer built after it follows the hello.

## 3. Why it is safe

* **Only receive pools move, and only forward.** Catch-up never touches a send pool. A pad is used
  twice only if a sender uses the same bytes twice, and a sender's cursors only move forward on its
  own. Burning forward moves the receiver's cursor past material it reserves (which erases it) or
  finds already holding an erased word (which it leaves as it is); either way nothing below the cursor
  can be issued again (`resync.rs`, module docs).
* **Nothing moves before the hello verifies.** The receiver reads the slot the hello names (whole, at a
  slot boundary) and verifies with it before step 6. A forger succeeds with probability at most
  `(blocks + 1) / 2^128` per attempt, and the attempts add up as in `authentication.md`. Catch-up
  lets a forger aim at any unspent slot up to the end of the receiver's committed material, not only
  at the receiver's cursor.
  The bound does not depend on which slots are aimed at, and each slot has one role
  (`design-auth-slots.md`), so the material a forged hello is checked against was never a pad read as
  a key.
* **The receiver is never ahead of the sender.** An authentic hello naming `(a, e)` was made by the
  peer when its send cursors stood at `(a, e)`, and it spent the slot at `a`. After the catch-up and
  the spend, the receiver stands at `(a + 32, e)`, which is not past the peer. That is the invariant of
  `design-peer-sync.md`, section 2.
* **The offsets the session runs on are the sender's.** Between its hello and its first record a
  party spends nothing from its send encryption pool and, for the initiator, one authentication slot
  for the finished message, which the responder takes at its cursor as today. Records then start where
  both sides stand.

**A receiver rolled back under a live endpoint.** A receiver cannot tell a loss on the wire from a
loss of its own state. If its pool files are rolled back while its endpoint stays open, its copies of
the peer's pools stand behind the peer's next hello, exactly as after a loss, and so do its own send
pools. Following that hello, and answering it, would spend send material it has already used: the
reuse known issue #1 describes, repeated at every handshake, since nothing makes the endpoint resync.
Before this change the same hello was refused before anything was spent. Following is therefore
allowed only when all four pools are **witnessed**: `Endpoint::new` refuses bounds that can follow
anything otherwise. A witnessed pool notices a rollback under a live handle and burns past it, and the
endpoint's gate closes (`NotSynced`) at the next `start` or `accept`, and at the initiator's `finish`,
before anything more is spent. For the same reason, an endpoint given back by `abandon` stays synced
only if all four pools are witnessed (section 5). A rollback that takes the witness with it is not
noticed (#1).

**A replayed hello.** A hello is bound to the other side's fresh session id only for the responder's
hello. An initiator's hello that was never delivered can be delivered late, or replayed, once:

* The responder follows it to offsets the initiator has already passed. It burns nothing the initiator
  still holds, as the initiator has spent all of it.
* The responder spends the slot of its own hello. Without the finished message, which the attacker
  cannot make, no session opens. The responder gives up the handshake (section 5), and the initiator
  follows that one slot at its next `finish`.
* The second delivery names a slot the responder has spent, and is refused at step 2.

The responder's hello and the finished message cannot be replayed into another handshake: both are
bound to its session id.

## 4. Bounds

`Endpoint::new` takes the catch-up bounds as a required argument, so no default number is built in.
Bounds that can follow anything need all four pools witnessed (section 3):

```rust
pub struct CatchUp {
    /// Largest gap followed in one pool by one hello, in bytes.
    pub max_step: u64,
    /// Bytes catch-up may burn in the two receive pools together since the last applied sync response.
    pub budget: u64,
}
impl CatchUp {
    /// Follow nothing: a hello that is ahead is refused (after it verifies).
    pub const NONE: CatchUp = CatchUp { max_step: 0, budget: 0 };
}
```

* `max_step` plays the part of `max_burn` in `resync`: a peer further ahead than this in either pool
  is refused. An operator raises the limit or runs a resync with a larger `max_burn`.
* The **budget** limits what a faulty or hostile peer can make this side burn without anybody being
  involved. It counts in memory, resets when a sync response is applied, and is gone when the
  endpoint is dropped. Every reopen goes through the start-up rule, and so does an endpoint handed
  back by a failed handshake (section 5), so a resync bounded by the application's own `max_burn`
  comes before any further catch-up.
* A refusal on either bound fails the handshake like any other refusal. The endpoint comes back
  unsynced, and the application resyncs.
* What a handshake burned is reported (`Session::caught_up`), so that the application can tell that
  messages were lost.

## 5. Giving up a handshake

`Initiator::abandon(self) -> Endpoint` and `Responder::abandon(self) -> Endpoint` give the pools back
when an answer does not come. The session keys are dropped and zeroized. If all four pools are
witnessed, the endpoint keeps its synced state and its budget: nothing about the pools has changed
except that some material was spent, and a rollback noticed meanwhile still closes the gate at the next
`start` or `accept`. An endpoint with an unwitnessed pool comes back unsynced and resyncs first, as a
reopened one would, so that a rollback under it cannot make it reuse material at every attempt.

| Lost | What heals it |
|---|---|
| Records, either direction, or a close record | the session ends; the next handshake follows |
| The initiator's hello | the initiator gives up and starts again; the responder follows one slot |
| The responder's hello | both give up; the next handshake, at the initiator's `finish`, follows one slot |
| The finished message | the responder gives up; the initiator's session sends into nothing until it ends; the next handshake follows |
| A sync response the peer made (including for a forged request) | the next hello from that peer |

A handshake step that **fails** (a forged message, a refusal on a bound, any other error) hands its
endpoint back in a `HandshakeError`, **unsynced** whatever the failure. Before the next attempt the
application applies a fresh sync response, as after a reopen. That resync needs an answer from the
genuine peer, so a forged hello, reply or finished message can be tried against one endpoint once per
sync the peer answers, as before. This does not cap verification attempts in general: a forged sync
response can be retried against one request, and the forgery bound rests on `q (n+1) / 2^128` staying
negligible for any number of attempts that can be delivered, not on a cap (`authentication.md`).
Reopening the pools instead adds nothing to that and burns up to one lease of each send pool, which an
unauthenticated message could make the receiver spend
(`evidence-pad-consumption.md`, section 8). What the step spent before it failed stays spent, as after
`abandon`. Section 7 explains why a failure does not keep the endpoint synced.

## 6. A crash at each step

| Crash | State left | Recovery |
|---|---|---|
| During steps 1 to 5 | nothing changed | the start-up rule: resync, then a handshake |
| During the burn of step 6, in either pool | a receive cursor between its old place and its target | the start-up rule; the resync burns the rest. Burning is forward only, so no state in between allows a reuse |
| After step 6, before or during step 7 | caught up, the hello's slot unspent or spent | the same |
| After the handshake | as today | as today |

## 7. Alternatives

| Alternative | Why not proposed |
|---|---|
| Follow only in `Responder::accept` | Losses from responder to initiator would still need a resync |
| Follow the finished message or records too | Records must stay in order (`design-peer-sync.md`, section 8). The finished message always follows a hello that has just been followed |
| Hand the endpoint back **synced** after a failure, as `abandon` does | A forged handshake message could then be retried against one endpoint as fast as it can be delivered, with no sync from the genuine peer in between. Forged sync responses already can be, and the forgery bound does not rest on a cap (`authentication.md`), so this is a choice to keep the earlier cost of one sync per handshake attempt, not a need. A failure hands the endpoint back unsynced (section 5) |
| Drop the endpoint on a failure (the rule before `HandshakeError`) | The application must reopen the pools, which burns up to one lease of each send pool, and an unauthenticated message can cause it. The resync that follows a reopen is what limits forged handshake messages, and an unsynced endpoint needs it just the same |
| Count verification failures and stop the pool set past a threshold (`design-peer-sync.md`, section 4) | A failure spends nothing. A stop would let anybody who can deliver a forged message disable the pair until somebody looks. A handshake failure already costs a resync; a record failure ends the session |
| One number instead of two | A per-step limit catches a single large jump (a long outage, a lease larger than expected) separately from many small ones, as `max_burn` does for `resync` |
| Follow before verifying, verify after | A forged hello would burn material: the gap verify-before-consuming closed |
| Follow on unwitnessed pools too | A receiver rolled back under a live endpoint would reuse its own send material at every handshake (section 3) |
| The initiator's hello also carries its receive cursors, and a responder whose send cursors are behind them refuses before spending | Detects a rolled-back responder on any pools, but changes the message format and version and covers the responder only. Not made |
| Unwitnessed pools notice a rollback under a live handle from the handle's own memory | Would let unwitnessed endpoints follow when the rollback happens under a live process. A change to the pools with its own design. Not made |

## 8. What stays uncovered

* **A restored party** (#1), beyond what the start-up rule and a restore witness already do. A
  rollback that takes the witness with it is not noticed, and a live endpoint over such pools follows
  the next hello and reuses send material as in section 3.
* **Unwitnessed pools get no automatic recovery**: every loss needs a resync, as before this change.
* **Two users of one pool set.** Exclusive claims and lanes are step 5. Following needs witnessed
  pools, and a witness admits one handle at a time (`WitnessError::Busy`; a pool opened with another
  witness finds no record there and stops), so a second user of the same pools fails at open. On
  unwitnessed pools, which follow nothing, a second user that moves a receive pool past the hello's
  offsets between steps 4 and 7 makes the handshake fail (the encryption cursor is not where the hello
  says, or the slot spent is not the slot checked); one that moves it forward but short of them makes
  `caught_up` report more than this side burned. Nothing is reused either way.
* **Material lost with a message is burned**: it carried no data.
* **Availability.** An attacker who can drop traffic can stop it, and can spend the budget by dropping
  enough messages, which then requires a resync. Each forged sync request still costs the responder one
  authentication slot, and the peer follows that slot from the next hello, so a flood of forged
  requests also spends the peer's budget.
* **The budget is per endpoint, in memory.** An application that resyncs automatically with a large
  `max_burn` after every refusal sets the budget aside.
* **A reply to an abandoned handshake** passed to a newer attempt fails it (`WrongSession`) and
  hands the endpoint back unsynced, so a resync follows. The session id is public (bytes 4 to 20 of
  a hello), so an application can drop stale replies before passing them.
* **Liveness.** Tests show that each single loss heals. That the pair always heals is not shown.
* The argument of section 3 has had no independent review.

## 9. Tests

Written before the code, in `session/catch_up_tests.rs` and `resync/witness_tests.rs`. Against the
code before this change, with the new interface in place but no catch-up, 19 tests failed: 17 of the
18 new catch-up tests and the 2 existing tests whose expected error changed (below). The 2 new tests
that passed guard behaviour that was already there: a hello already delivered is refused as behind,
and a rollback after a handshake was given up still closes the gate. The tests added for the review
(section 11) were also written first; 5 of them failed before their fixes.

Catch-up runs on witnessed pools, each with a lease of 1; the tests read cursors from the pools'
records (`Pool::recorded_stats`), since a witnessed pool admits one handle at a time.

* Each row of the table in section 5: lost records in each direction and in both at once, a lost
  initiator hello, a lost responder hello, a lost finished message, a sync response the requester
  never applied. After the next handshake both pairs of cursors agree, data flows, and
  `Session::caught_up` reports exactly what was burned.
* A forged hello aimed ahead of the receiver at 26 offsets, up to the last slot and the end of the
  encryption pool, and forged responder hellos at the initiator: refused, all eight cursors unchanged.
* A hello that was delivered, delivered again: refused as behind, nothing changed. A hello that was
  never delivered, delivered late: followed, no session without the finished message, refused the
  second time; the next handshake then heals both directions.
* A genuine hello over `max_step` in each pool and in each direction, and `CatchUp::NONE`: refused,
  nothing changed. A gap of exactly `max_step` and a catch-up of exactly what is left of the budget:
  followed. Catch-ups that add up past the budget: refused, nothing changed. After a sync response is
  applied, the budget is whole again.
* Offsets off a slot or word boundary, beyond the receiver's material, and so large that adding a slot
  overflows: refused with an error other than `Authentication`, which shows nothing was read. A hello
  in step at a receive pool with no slot left reports exhaustion, as before this change.
* A crash injected after the authentication pool is burned, after both are burned, and after the
  hello's slot is spent, at the responder and at the initiator: no receiver is past its sender, and
  after both restart and resync the pair is in step, data flows and no send cursor moved back. A crash
  between two reservations inside one pool's burn is not injected; it leaves a cursor between the
  same two points. Burning to a target off a word short of the end of a pool is refused.
* A second user moving the receive authentication or encryption pool between check and spend, on
  unwitnessed pools and a hello in step: refused.
* Unwitnessed pools: bounds that can follow are refused at `Endpoint::new`, also with one unwitnessed
  pool among witnessed ones; an endpoint given back is unsynced. A responder rolled back under a live
  endpoint refuses the next hello before spending anything (unwitnessed, following nothing) or is
  refused as `NotSynced` (witnessed). A rollback of the initiator's pools between `start` and
  `finish` is refused as `NotSynced`. A witnessed endpoint given back keeps its synced state, and after
  a rollback of both parties' pools it is refused at the next start.
* A randomised run, four seeds of 40 rounds: each handshake message and record may be lost or forged,
  hellos are forged both with a wrong tag and with offsets moved ahead under the right tag, and earlier
  initiator hellos are replayed. Handshakes are given up, failed handshakes are followed by a restart
  and a resync, and sessions exchange records. After every step no receive cursor is past its sender,
  every record accepted is the one sent, in order, and a forged hello changes no cursor. At the end, a
  record is lost each way and the next, clean, handshake follows exactly those without a resync. The
  run checks that catch-up and restarts both happened. Sync messages are not lost or forged, and
  records are not reordered or delayed.

Two existing tests now expect a different error: a responder hello with a flipped cursor byte is
refused as beyond the pool before anything is read (`ResyncExceedsPool`, was `OutOfStep`), and a
responder that follows nothing refuses a hello that is ahead with `CatchUpExceedsPolicy` (was
`OutOfStep`). A unit test of exhaustion now reads the next slot the way the finished message and
records do.

Each rule was then undone by hand and the tests run:

| Rule undone | Tests failing |
|---|---|
| A hello behind is refused | 6 |
| Verify before burning (verify after it instead) | 3 |
| `max_step` | 3 |
| The budget | 2 |
| The budget made whole by a sync response | 1 |
| Offsets on a boundary | 1 |
| An authentication offset beyond the pool refused before reading | 2 |
| An encryption offset beyond the pool refused before reading | 2 |
| The encryption cursor checked after the burn | 1 |
| The initiator follows (only the responder does) | 9 |
| The encryption pool burned | 10 |
| What was burned reported | 12 |
| Following needs every pool witnessed | 1 |
| An unwitnessed endpoint given back is unsynced | 1 |
| `finish` checks the gate again | 1 |
| Exhaustion in step reported as exhaustion | 1 |
| Burning short of the end refused off a word | 1 |
| A gap of exactly `max_step` followed | 1 |
| Exactly the budget left followed | 1 |
| The slot spent compared with the slot checked | 0 |

The last survives because the hello is verified again with the bytes actually spent, which fails on
another slot; the comparison is kept as a second check.

## 10. What was built

| Where | Change |
|---|---|
| `cybermesh-transport`, `session.rs` | `follow_hello` (section 2) on both hellos; `CatchUp` and the bounds, refused unless every pool is witnessed; `Initiator::abandon`, `Responder::abandon`; `Session::caught_up`; errors `CatchUpExceedsPolicy` and `CatchUpBudget`; the budget made whole when a sync response is applied; `Initiator::finish` checks the gate again |
| `cybermesh-transport`, `resync.rs` | burning an unslotted pool forward is shared with catch-up (`burn_to`), to a target offset |
| `cybermesh-entropy` | `Pool::recorded_stats`: a pool's recorded accounting, read without opening it |
| Documentation | this file, `design-peer-sync.md`, `transport-protocol.md`, `known-issues.md` (#2 stays open), `formal-model.md` |

## 11. Review during development

One independent review of the code and this document. Each finding below is fixed, and those that
change behaviour have a test that failed without the fix.

| Finding | Fix |
|---|---|
| A responder whose unwitnessed pools are rolled back under a live endpoint followed the next hello and answered with a send slot it had already used, at every handshake; before this change the hello was refused before anything was spent. `abandon` keeping an unwitnessed endpoint synced repeated the same on the initiator's side | Following needs all four pools witnessed; an unwitnessed endpoint given back is unsynced; `Initiator::finish` checks the gate again (section 3) |
| A gap of exactly `max_step`, and a catch-up of exactly the budget left, were not tested | Tested |
| The randomised run rarely had anything to follow when it checked healing, forged hellos only with a wrong tag, and the claims about it were wider than the run | A loss each way before the clean round, forged offsets under the right tag, and the description corrected |
| `burn_to` discarded the rest of a pool for a gap under a word wherever it arose, which would have put a receiver past its sender; unreachable, as every target is on a word | Refused unless the target is the end of the pool |
| A hello in step at a receive pool with no slot left was reported as beyond the pool, not as exhaustion | Reported as exhaustion again |
| The budget was checked and charged in two atomic steps | One (`fetch_update`) |
| This document said `CatchUp::NONE` behaves as before (it now verifies first and refuses with another error), that a second user always makes the handshake fail, and that burning erases what it passes; the test counts mixed new and changed tests; `design-peer-sync.md` kept the pre-verification policy check and "before a person looks" | Corrected |
