# Design: a restore witness for the entropy pools (known issue #1)

Status: **proposal, nothing built.** Experimental, unaudited. This describes what would close the part of
known issue #1 that the start-up gate (#73) and the model checks (#77) could not, what it would not
close, and the choices that are the owner's to make. Nothing here has been implemented, tested or
modelled yet, and no claim below is a result.

## 1. What is still open

After the start-up gate, a restored party asks before it speaks, and a stale response is refused.
What remains (`known-issues.md` #1, `formal-model.md` `startup_both_loss_*`):

1. **Messages lost or in flight at the restore.** The restored party reuses authentication slots and
   pad bytes it spent after its backup. The peer never received those messages, so its copy of the
   slot is unspent and a forgery at that slot is possible. The model finds this (`NoAuthReuse` and
   `NoForgery` violated); `NoPadReuse` was not finished beyond `MaxSends = 2`.
2. **Both parties restored to the same moment.** Cursors agree, so nothing is detected and the same
   pad meets the same plaintext.
3. **An endpoint kept alive across a disk rollback** keeps its in-memory synced flag
   (`startup_both_keepflag_pad`: pad reuse).

All three have one root: **the pool directory is the only record of what was spent, and a restore
rewinds that record together with the material.** Nothing outside the restored files remembers.
Resynchronisation between peers cannot help for (1) and (2), because the peer cannot know what a
lost message consumed.

## 2. The idea

Keep a second, tiny record of the spend **in a different failure domain** than the pool directory:
a *witness* holding, per pool, a **floor**: a cursor value that no byte at or beyond has been issued
past. The pool never issues a byte beyond the floor without raising it first, and on open it burns
forward to the floor.

```
Witness (per pool):  floor(pool) -> u64          // durable, never decreases
                     raise(pool, to) -> ()       // durable before it returns; refuses to lower

Pool::reserve(len):  if floor > cursor:  burn forward to floor (as in open)       // catches a rollback under a live process
                     end = cursor + len
                     if end > floor:  raise(pool, round_up(end, LEASE))   // 1. witness first
                     write cursor = end, sync                              // 2. then the cursor (as today)
                     read and erase the bytes                              // 3. then the bytes (as today)

Pool::open:          if floor > cursor:  write cursor = floor, sync, erase [cursor, floor)
                     if floor - cursor > LEASE: report "restore detected"
```

Why this closes the three cases, **if the witness is not rolled back with the pool**:

* The restored cursor is moved to at least the highest cursor ever issued (the floor is a bound
  above it), so every slot and pad byte that was spent, including those of lost or in-flight
  messages, is burned. Nothing is reissued.
* Both parties restored: each has its own witness, so each burns to its own floor. The cursors may
  now differ, which the existing resync handles (it burns both sides to the larger one).
* A live endpoint with a stale flag: `reserve` compares the cursor with the floor each time, so the
  pool underneath moves forward at the next use and spent material is not offered. This needs one
  witness read per reservation (or a cached floor, which a rollback under a live process would
  defeat), a cost that matters for a hardware witness. (The gate is still needed for the
  peer-synchronisation order; this does not replace it.)
* The same applies to the **receive** pools. Their cursor records which of the peer's one-time MACs
  and pads I already accepted; rewinding it re-accepts a replayed message. Covering all four pools
  with the same hook closes that too.

Writing the witness first means a crash between the two writes burns material (the floor ahead of the
cursor), never reissues it. This is the same write-ahead discipline the pool already uses for the
cursor and its data.

`LEASE` trades cost against waste: the witness is written once per lease, but a normal restart burns up
to the rest of the current lease (the floor is a rounded-up boundary). Both peers are brought to the
same cursor by the existing resync, which a restart already requires.

## 3. What a witness is, and how strong each kind is

The design is only as strong as the witness's independence from whatever is rolled back. This is the
choice that matters, and it is the owner's.

| Witness | Survives | Does not survive | Cost and notes |
|---|---|---|---|
| **File on another volume** (not in the backup set) | restoring a pool directory from a backup; a copy of the pool directory | a whole-machine or whole-disk image rollback; a hypervisor snapshot of the VM; an attacker with write access | No dependency, easy to test. **Protects against the common accident, not against an adversary.** |
| **Hardware monotonic counter / NV index** (TPM 2.0 NV, a secure element) | disk image rollback, VM snapshot restore, offline copying | an attacker with the device's owner authorisation; loss of the device (then pools are burned, safe but unusable) | Per-write limits and wear mean a coarse `LEASE`. Platform specific; an extra unaudited dependency. |
| **Remote append-only log or third party** | machine loss and rollback | the party or the network being unavailable or hostile | Adds a trust party and an availability dependency. The traffic reveals when pads are used. |
| **A policy that makes restores impossible** (volume encryption with a key sealed to a counter) | the same as a hardware counter, in effect | | Operational, not code; same hardware dependency. |

Whichever is used, the witness being missing or unreadable for a pool that has one must **fail closed**
(no `reserve`, no silent fall back to "no witness"): this follows the standing rule against silent
downgrades. A pool created without a witness stays an explicit, recorded mode that reports itself as
unwitnessed.

## 4. What this does not close

* A **witness that is rolled back together with the pool** (same volume, same image). Then the
  design adds nothing, and the documentation must say so for the file backend.
* A **lying or compromised witness**, or an attacker who can lower it.
* **Availability.** A broken witness stops all spending (by design). A lost hardware witness burns
  the pools.
* **Erasure on SSDs and snapshots** (issue #5): if an image of the old material survives elsewhere,
  the *secrecy* of those old bytes is a separate problem; the witness only stops them being reused.
* **Issues #2 and #3** (multiplexing, the handshake proof) are untouched.
* Two peers each restored **and** their witnesses lost: undetected, as today.

## 5. Changes it would need

| Where | Change |
|---|---|
| `cybermesh-entropy` | a `Witness` trait; `Pool::create`/`open` take a witness (or an explicit `Unwitnessed` marker); the raise-before-advance step in `reserve_locked`, `burn`/resync paths and replenish bookkeeping; burn-to-floor on open; a `RestoreDetected` signal; a file backend. |
| `cybermesh-transport` | surface the detection (an `Endpoint` that opens on a rolled-back pool reports it and is unsynced); no protocol change, sizes and `VERSION` stay. |
| `cybermesh-node` / config | where the witness lives; refuse to start without one unless the operator opts out explicitly; report the mode. |
| Model | extend `TrustFabricResync.tla` with a floor: a restore sets each cursor to the larger of the backup and the floor. Expected to make the loss configurations hold, but **this is close to true by construction**: it checks the interaction with the existing resync and gate, not the witness. State that in the results. |
| Tests | crash injection between the witness write and the cursor write (the pool already has a crash point); a restore from a backup with the witness intact (no reuse); with the witness missing (refused); concurrent reservers; the two-restored case; mutation checks on the ordering. |
| Docs | `known-issues.md` #1 status and the operational rule, `transport-protocol.md`, `formal-model.md`, and an explicit table of which witness protects against what. |

## 6. Decisions I need from the owner

1. **Which witness first.** I recommend the file backend plus the trait, so the pool logic, ordering and
   tests exist and are reviewable, with the documentation saying plainly that it protects against
   accidental restores only. A hardware backend would follow, only if you have a platform in mind.
2. **`LEASE`.** A default of 1 MiB of each pool is my starting guess (about one write per megabyte
   spent); this should be set from how big the pools are and how often a pair restarts. Not measured.
3. **Strictness at open when the witness is missing:** refuse (my recommendation), or allow an
   explicit `--unwitnessed` mode that is reported in the node's status.
4. **Whether detection of a restore should stop the endpoint** (my recommendation: the endpoint
   starts unsynced and reports it, and the operator decides) or burn silently.

## 7. Plan

1. Agree this design (decisions above). No code before that.
2. Model first: add the floor to the TLA+ spec and run the loss configurations; record the result and
   its limits.
3. The trait and the file backend in `cybermesh-entropy`, tests first (crash points, restore with the
   witness intact and missing).
4. Wire it into the transport and the node, with the unwitnessed mode explicit.
5. Update `known-issues.md`: #1 moves from "Unresolved" to "Mitigated, given an independent witness"
   at most; it stays Critical until a witness with a real independence guarantee is in use and the
   whole protocol has an independent review.
