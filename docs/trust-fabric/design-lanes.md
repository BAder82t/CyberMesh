# Design: exclusive claims and lanes (known issue #2, step 5)

Status: **implemented in `cybermesh-entropy` and `cybermesh-transport`.** Experimental, unaudited. The
claims rest on tests, including a claim held by a process that is killed, not on a model or an outside
review. This is step 5 of
`design-peer-sync.md` (section 7), after catching up from the hello (`design-catch-up.md`). Nothing
here closes known issue #2 or changes its status.

## 1. The gap

An `Endpoint` assumes it is the only user of its four pools. Nothing enforces that, and nothing
supports more than one session at a time:

1. **A second user of the same pools.** Each reservation is locked, so no byte is issued twice, but two
   endpoints over the same pools interleave their reservations, and the pair falls out of step at
   every message. A **witnessed** pool already admits one handle at a time (its witness record is
   locked, `WitnessError::Busy`), so a second endpoint over witnessed pools fails at open. An
   **unwitnessed** pool admits any number of handles: each operation locks the cursor file only while
   it runs.
2. **Concurrent sessions.** One pool cannot be shared between sessions without agreeing on an order
   and reading records at arbitrary offsets, which forward-only erasure forbids
   (`design-peer-sync.md`, section 5). The design chosen there is static: one **lane**, a set of four
   pools, per concurrent session.
3. **Replenishing a pool that a session holds.** The documented cure for `KeyExhausted` is to append
   the same batch on both sides (`Pool::replenish`) and continue. That needs a handle on the pool.
   For a witnessed pool the session holds the only one, so the cure means dropping the session and
   the endpoint, reopening, and resyncing (the start-up rule). Catch-up needs witnessed pools, so
   this is the common case.

## 2. Proposal

### 2.1 Exclusive claims, held by the endpoint

* `Pool::claim(&self) -> Result<Claim, EntropyError>` (`cybermesh-entropy`) takes an exclusive lock on
  the pool's claim file (`<id>.claim`, empty, mode `0600`) and holds it until the `Claim` is dropped.
  Another holder makes it fail with `EntropyError::Claimed`. The lock is the operating system's file
  lock (`File::try_lock`, as the witness uses), so it is released when the holding process ends.
* The claim file is made by `Pool::create`, after the pool, and never again: a claim file removed
  under a live endpoint (a clean-up of "stale lock files") makes later claims fail
  (`EntropyError::ClaimMissing`) instead of succeeding beside the live one. A claim opens the file
  read-only, so a pool directory that cannot be written can still be claimed, and refuses one that
  others can read (`Permissions`) or that is not a regular file, a symbolic link included (`Corrupt`).
  The pool's directory is made absolute when the pool is opened, so a relative path names the same
  claim file whatever the working directory later is.
* `Endpoint::new`, after its existing checks, claims all four pools and keeps the claims as long as it
  lives. A second endpoint over any of them fails with `TransportError::PoolInUse { pool }` before
  anything is read or spent.
* The claims travel with the endpoint through `Initiator`, `Responder` and `Session`, and through
  `abandon` and `into_endpoint`, and are released when it is dropped on any path. A failed handshake
  step hands the endpoint back in its `HandshakeError`, which holds the claims until it is dropped or
  the endpoint is taken out of it.
* The same rule holds for witnessed and unwitnessed pools. For witnessed pools it repeats what the
  witness lock already does.
* **Plain `Pool` handles are not stopped.** A claim stops a second endpoint, not every second user:
  inspection (`Pool::recorded_stats`) and the replenishment of an unwitnessed pool by another process
  stay possible, as `design-replenish.md` requires.

A separate claim file is used rather than locking the pool file itself: on Windows a file lock also
blocks reading and writing through other handles, and where locks are emulated with record locks
(some network file systems), closing any handle on a file drops its locks, and every plain handle
opens the pool file.

### 2.2 Lanes

A lane is a complete set of four distinct pools, provisioned like any other: one encryption pool and
one authentication pool in each direction, the same four on both sides. `n` concurrent sessions need
`n` lanes. No lane type is added:

* Which lane a connection uses is chosen by the application and is public. A **busy** lane fails at
  `Endpoint::new` (`PoolInUse`) over unwitnessed pools, and already when its pools are opened
  (`WitnessError::Busy`) over witnessed ones; a lane provisioned with a pool of another lane fails the
  same way while the other is open.
* A **wrong** lane (the two sides open different lanes) fails at the first hello, before anything is
  spent: with `Authentication` (the material differs), or, when the hello's offsets do not fit the
  receiving lane, earlier with `OutOfStep` or `ResyncExceedsPool`. An application that took such an
  `OutOfStep` for a restore and resynced across the wrong lane would only waste a slot of its own lane.
  A record or finished message from a session on another lane fails with `WrongSession` before any
  material is read.
* Each lane has its own cursors, start-up rule, resync, catch-up bounds and budget. A loss on one lane
  is followed at that lane's next hello and does not touch another lane.
* `Endpoint::pool_ids()` returns the four pool ids, so that an application can log which lane an
  endpoint holds and check it against the peer's out of band.
* One witness directory can serve every lane: its records are per pool.

### 2.3 Replenishing through the endpoint

`Endpoint::replenish(pool, at, batch)` and `Session::replenish(pool, at, batch)` call
`Pool::replenish` on one of the endpoint's own pools (`pool` names it: send or receive, encryption or
authentication) and return its result unchanged (`Replenished`, `CapacityMismatch`, `NotThisBatch`,
and the rest). A session that reports `KeyExhausted` can then be replenished on both sides and
continue, with witnessed pools too. The order rule of `design-replenish.md` stays the caller's: the
receiving side of a direction first.

## 3. Why it is safe

* **A claim only refuses.** `Endpoint::new` takes the claims before it reads or spends anything, and a
  refused claim changes nothing. Releasing a claim changes nothing either.
* **Claims do not touch the material or the cursors.** The claim file holds no data; the pool's own
  locking per operation, the witness and the cursor record are unchanged.
* **Replenishing through the endpoint is the same call** on the same handle, under the handle's own
  mutex and file lock. It appends past the committed end and never moves a cursor back
  (`design-replenish.md`; a witnessed pool may burn forward when it settles).
* **Lanes share no material**, so nothing one lane does can make another reuse a byte. A message
  carried to the wrong lane meets material it was not made with and is refused.

## 4. Alternatives

| Alternative | Why not proposed |
|---|---|
| Every unwitnessed `Pool::open` exclusive, as witnessed pools are | Uniform, and also stops plain handles under an endpoint, but reverses the requirement of `design-replenish.md` that a replenishment can be repeated from any process, and its tests of racing processes |
| A lane identifier in the hello, for a clear error on a wrong lane | A wrong lane already fails before anything is spent. It changes the message format and version for a clearer error only |
| Allocating one pool among several sessions | Needs agreement on an order and records read at arbitrary offsets (`design-peer-sync.md`, section 5) |
| A lane type that derives the four pool ids from a lane number | A provisioning convention with no provisioning code in the repository to serve; any four distinct pools make a lane |
| No replenishment through the endpoint | Leaves `KeyExhausted` on witnessed pools curable only by dropping the session, reopening and resyncing |

## 5. What stays uncovered

* **Plain handles and raw file access.** A claim stops a second endpoint. A `Pool` opened directly,
  or a process writing the files, can still move a cursor under an endpoint (unwitnessed pools).
* **File locks are advisory.** On local file systems of Linux and macOS a lock belongs to one open
  file, so two claims in one process exclude each other, and the tests show it. On network file
  systems a lock may be emulated with record locks, which do not exclude a second claim in the same
  process; on Windows a lock may outlive its process for a while. A copy of a pool directory has its
  own claim file and is not stopped by the original's claim (a copy or restore is #1). A tool that
  **replaces** the claim file (writing a new file and renaming it over the old) lets a second claim
  succeed beside a live one; removing it only makes later claims fail.
* **Material cannot move between lanes**: one lane can run out while another is unused.
* **One session per lane at a time.** Concurrency inside one lane is not supported, and the
  multiplexed agreement named as closing known issue #2 is not built: lanes are a static partition.
* **Which lane to use** is the application's choice; a wrong lane is reported as `Authentication`,
  like a forgery, or as `OutOfStep` or `ResyncExceedsPool`, like a peer that is behind or beyond the
  material.

## 6. Tests

Written before the code, in `cybermesh-entropy` (`claim_tests.rs`) and `cybermesh-transport`
(`session/lane_tests.rs`). Against the code before this change, with the new interface in place, 7
failed. The 6 that passed guard behaviour that was already there: claims on two pools in one directory
do not interfere, a claim does not stop other handles, witnessed pools refuse a second handle, a wrong
lane fails at the first hello, a record from another lane is refused, and two lanes carry two sessions.

* A claim is exclusive until dropped, also against a second claim through the same handle. It does not
  stop operations through another handle; the claim file holds no data and is private to its owner.
  Claims on two pools in one directory are independent.
* A claim held by a child process (the test binary started again) refuses the parent's claim, and is
  released when the child is killed.
* A second endpoint over the same four pools fails with `PoolInUse` while the first lives, for either
  role, with every recorded cursor unchanged, and opens once the first is dropped. Over witnessed
  pools, a second handle cannot even be opened.
* A lane provisioned with a pool of another lane is refused while the other lane is open, naming the
  shared pool, and opens once it is closed.
* The claims follow the endpoint through a handshake given up on both sides, a whole handshake and
  session, `into_endpoint`, and a failed handshake (since `HandshakeError`, inside the error), and are
  released at each drop.
* Two witnessed lanes carry two sessions at once with records interleaved across them; a loss on one
  is followed at its next hello and leaves the other's cursors unchanged; one runs out while the other
  goes on.
* A wrong lane fails at the first hello with `Authentication`, nothing spent on the receiving lane; a
  record from a session on another lane fails with `WrongSession`, nothing spent.
* A session whose encryption pool is exhausted is replenished on both sides through
  `Session::replenish`, the receiving side first, and continues; repeating the call adds nothing; the
  pool's errors come back unchanged.
* Each `PoolRole` reaches its own pool: batches of different lengths appended through the four roles
  land in the four pools, in order; `Endpoint::pool_ids` returns the ids in that order.

Added for the review (section 9), also first: 5 failed before their fixes (a removed claim file, one
others can read, a symbolic link, a read-only directory, a relative directory), and 3 that passed
close gaps in coverage (a shared pool in each of the four places, a wrong lane whose cursors are
ahead, an authentication pool replenished after `KeyExhausted`).

* A claim file removed under a live holder makes later claims fail with `ClaimMissing`, also after
  the holder lets go, and is not made again. One that others can read is refused (`Permissions`); a
  symbolic link is refused (`Corrupt`) and nothing is made where it points. A pool in a directory
  that cannot be written can be claimed. A pool opened by a relative path keeps its absolute
  directory.
* A lane provisioned with a pool of another lane is refused in each of the four places, naming the
  place.
* A wrong lane whose cursors are ahead of the hello: `OutOfStep`, nothing spent on it.
* A session whose authentication pool ran out continues after both sides replenish it through the
  session.

Five existing tests held a second endpoint over pools another endpoint still held, to read its cursors
or to stand for a restart while a session stayed open. They now read cursors from the pools' records
(`Rig::cursors`, without opening anything) or drop the first endpoint before the restart. One of them
also assumed the 26-byte pool header of before `design-erased-words.md`; it now computes it.

Each rule was then undone by hand and the tests run:

| Rule undone | Tests failing |
|---|---|
| A claim takes a lock | 5 |
| The endpoint takes the claims | 3 |
| The endpoint keeps them while it lives | 3 |
| A refused claim is reported as `PoolInUse` | 3 |
| `replenish` reaches the send encryption pool for `SendEncryption` | 2 |
| `replenish` reaches the receive authentication pool for `ReceiveAuthentication` | 1 |
| A removed claim file is not made again | 1 |
| A claim file others can read is refused | 1 |
| A claim file that is not a regular file is refused | 1 |
| The pool's directory made absolute | 1 |
| All four pools claimed (only two instead) | 1 |

## 7. Documentation found out of date while reviewing the limitations

Corrected with this change:

| Where | What it says | What is true |
|---|---|---|
| `known-issues.md`, #1 | an endpoint kept alive across a disk rollback keeps its synced flag | only over unwitnessed pools; a witnessed pool notices the rollback and the gate closes (`design-catch-up.md`) |
| `known-issues.md`, #1 | a sentence in the first person about later slots | the same reasoning in the register's voice: later slots are expected to be unaffected, by the structure of the MAC, but that is reasoning, not a tested result |
| `known-issues.md`, #2 | the handshake compares cursors before consuming anything (`OutOfStep`) | it refuses cursors behind its own and follows those ahead, on witnessed pools |
| `known-issues.md`, end | the formal models have not been written | a bounded TLA+ model of cursors and resynchronisation exists (`formal-model.md`); no model of the handshake and no paper |
| `known-issues.md`, #5 | `Pool` overwrites consumed regions | it overwrites what it issues and what it burns; a reservation refused as `Burned` (its region already holds an erased word) leaves that region as it is, below the cursor: material never issued, which burning forward in an unslotted pool also leaves |
| `limitations.md` | shares and their label (set id, epoch) are not authenticated; the MAC layer is not built | true of `cybermesh-sharing` alone; `cybermesh-trust::shares` tags shares and their label for dealt shares, not refreshed ones |
| `limitations.md` | two bullets both introduce proactive refresh | one bullet |
| `transport-protocol.md` | after `KeyExhausted`, both parties replenish and continue | impossible with witnessed pools while the session holds them, until section 2.3 is built |

## 8. What was built

| Where | Change |
|---|---|
| `cybermesh-entropy` | `Pool::claim` and `Claim`; the claim file made by `Pool::create`; `EntropyError::Claimed` and `ClaimMissing`; a pool remembers its absolute directory |
| `cybermesh-transport` | `Endpoint::new` claims its four pools (`PoolInUse`); `Endpoint::pool_ids`; `PoolRole`, `Endpoint::replenish` and `Session::replenish` |
| Documentation | this file, `design-peer-sync.md` (status, sections 5 and 7), `transport-protocol.md`, `known-issues.md`, `limitations.md` (section 7) |

## 9. Review during development

One independent review of the code and this document found no critical or high issue. Each finding
below is fixed; those that change behaviour have a test that failed without the fix.

| Finding | Fix |
|---|---|
| A claim file removed under a live endpoint was made again by the next claim, which then succeeded beside the live one | The claim file is made with the pool and never again; a missing one fails the claim |
| Claims on two of the four pools were never exercised by a test | The shared-pool test runs for each of the four places |
| This document said a wrong lane fails with `Authentication` and a busy lane at `Endpoint::new`; a wrong lane whose cursors are ahead fails with `OutOfStep`, and a busy witnessed lane already at open | Corrected, and the first tested |
| A relative pool directory was resolved again at each claim | The directory is made absolute when the pool is opened |
| A claim file others could read was accepted; a symbolic link was followed | Both refused |
| A pool directory that cannot be written could no longer be used by an endpoint | The claim opens its file read-only; the file is made with the pool |
| The platform notes on file locks, "never moves a cursor", the error documentation of `Endpoint::new` and `PoolRole`, the clean-up of the child process in the cross-process test, a test of an authentication pool replenished after `KeyExhausted`, and the status line of `design-peer-sync.md` | Corrected or added |
