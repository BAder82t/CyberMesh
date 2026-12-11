# Design: a restore witness for the entropy pools (known issue #1)

Status: **implemented in `cybermesh-entropy` and `cybermesh-transport` with a file witness; experimental,
unaudited.** No hardware or remote witness exists. The model results (`formal-model.md`) concern an
idealised witness and are close to true by construction; the code is checked by its tests, not by the
model. Known issue #1 is not closed.

## 1. The gap this addresses

After the start-up gate, a restored party asks before it speaks, and a stale response is refused.
What remained (`known-issues.md` #1, `formal-model.md` `startup_both_loss_*`):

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

## 2. The mechanism

Keep a second, tiny record of the spend **in a different failure domain** than the pool directory: a
*witness* holding, per pool, a `floor` that no issued byte lies beyond, and a `base` that the cursor can
never legitimately be below.

```
Pool::reserve(len):  if cursor < what this handle last wrote:  burn to floor, count a restore
                     end = cursor + len
                     if end passes the floor (or leaves a gap below it under 8 bytes):
                         witness: base = cursor, floor = next multiple of LEASE   // 1. witness first
                     write cursor = end, sync                                     // 2. then the cursor
                     read and erase the bytes                                     // 3. then the bytes

Pool::open:          claim the witness record exclusively
                     if cursor > floor:  refuse (the witness was rolled back or replaced)
                     if cursor < base:   count a restore
                     burn forward to floor, record base = floor
```

Why this covers the cases in section 1, **if the witness is not rolled back with the pool**:

* The restored cursor is moved to the floor, so every slot and pad byte that was spent, including those
  of lost or in-flight messages, is burned.
* Both parties restored: each has its own witness and burns to its own floor; resync then brings the two
  to the larger cursor.
* A rollback under a live process: the handle is the only writer (the claim is exclusive) and remembers
  its cursor, so a lower one on disk is a rollback. No witness read is needed per reservation.
* The receive pools are covered the same way, which also stops a rollback from re-accepting a replayed
  message.
* A copy taken before a replenishment is shorter than the floor; it is burned to its end, and the rest of
  the way once the material is appended again.

Writing the witness first means a crash between the two writes burns material and never reissues it.

**Lease.** `LEASE` trades witness writes against waste: the witness is written about once per lease, and a
restart burns up to about one lease (plus at most 7 bytes) of each leased pool. A peer's resync
`max_burn` must allow that. A pool smaller than the lease is burned whole at the first restart. **Receive
pools must use a lease of 1** (the endpoint refuses otherwise): a larger one would move a restarted
party's receive cursor past its peer's send cursor, and it would then refuse the peer's sync response as
stale.

**Restore detection** is evidence, not a guarantee: a rollback that stays at or above `base` is
neutralised by the burn without being counted at open. A detected restore leaves the endpoint unsynced
(`Endpoint::restore_detected`), including when it happens under a live endpoint.

## 3. What a witness is, and how strong each kind is

The design is only as strong as the witness's independence from whatever is rolled back. This is the
choice that matters.

| Witness | Survives | Does not survive | Cost and notes |
|---|---|---|---|
| **File on another volume** (not in the backup set) | restoring a pool directory from a backup; a copy of the pool directory | a whole-machine or whole-disk image rollback; a hypervisor snapshot of the VM; an attacker with write access | No dependency, easy to test. **Protects against the common accident, not against an adversary.** |
| **Hardware monotonic counter / NV index** (TPM 2.0 NV, a secure element) | disk image rollback, VM snapshot restore, offline copying | an attacker with the device's owner authorisation; loss of the device (then pools are burned, safe but unusable) | Per-write limits and wear mean a coarse `LEASE`. Platform specific; an extra unaudited dependency. |
| **Remote append-only log or third party** | machine loss and rollback | the party or the network being unavailable or hostile | Adds a trust party and an availability dependency. The traffic reveals when pads are used. |
| **A policy that makes restores impossible** (volume encryption with a key sealed to a counter) | the same as a hardware counter, in effect | | Operational, not code; same hardware dependency. |

Whichever is used, the witness being missing or unreadable for a pool that has one must **fail closed**
(no `reserve`, no silent fall back to "no witness"): this follows the standing rule against silent
downgrades. A pool created without a witness stays an explicit, recorded mode that reports itself as
unwitnessed, and the transport refuses it: `Endpoint::new` builds an endpoint only from four witnessed
pools (`TransportError::Unwitnessed`), because a restore of an unwitnessed pool cannot be detected.

## 4. What this does not close

* A **witness that is rolled back together with the pool** (the same image, or another file system
  of the same disk or virtual machine). Then the design adds nothing, and the documentation must say so
  for the file backend. A witness on the pool's own file system is refused, so a snapshot of that one
  file system cannot take both.
* A **lying or compromised witness**, or an attacker who can lower it.
* **Availability.** A broken witness stops all spending (by design). A lost hardware witness burns
  the pools.
* **Erasure on SSDs and snapshots** (issue #5): if an image of the old material survives elsewhere,
  the *secrecy* of those old bytes is a separate problem; the witness only stops them being reused.
* **Issues #2 and #3** (multiplexing, the handshake proof) are untouched.
* Two peers each restored **and** their witnesses lost: undetected, as today.

## 5. What was built

| Where | What |
|---|---|
| `cybermesh-entropy` | `Witness` and `WitnessClaim` traits, `FileWitness`; every `Pool::create` and `open` states `Witnessed { witness, lease }`, or `Witnessing::Unwitnessed`, which exists only in tests and with the `unprotected-pools` feature. A pool created with a witness cannot be opened without it, and one created without cannot gain one. A missing, corrupt, busy or rolled-back witness stops the pool. A witness inside the pool directory or on the pool's file system is refused (`WitnessOnPoolFileSystem`; where the file system cannot be told, as on platforms other than Unix, too). Every `Witness` must answer both checks; `FileWitness::open_on_pool_file_system`, for tests, skips the second. |
| `cybermesh-transport` | every pool of an endpoint must be witnessed (`Unwitnessed` otherwise; `evidence-pad-consumption.md`); receive pools need a lease of 1; `Endpoint::restore_detected`; a restore seen under a live endpoint closes the handshake gate until the next resync; resync may follow a peer to the end of a pool across a gap shorter than a reservation. Message formats and `VERSION` are unchanged. |
| `cybermesh-node` | nothing: the node does not use the pools. |

Operational limits of the file witness:

* Use one witness directory per party, outside everything that backs up or restores the pool directory.
  Only containment in the pool directory is checked; a shared volume or disk image is not detected.
* A crash during creation of a witnessed pool can leave a pool without a record, or a record without a
  pool. Nothing has been issued; the leftover files have to be removed by hand.
* Both record slots sit in one small file, so a torn sector can lose both. The pool then stops.

## 6. Design choices taken

* The first backend is the file witness. A hardware backend waits for a target platform.
* The lease is chosen per pool at open. 1 MiB is a starting suggestion for send pools and has not been
  measured.
* There is no fallback to unwitnessed operation: it is a property fixed at creation.
* A detected restore leaves the endpoint unsynced and reports it.

## 7. What remains

* A witness that a disk or machine rollback cannot reach (hardware or remote).
* Measurement of lease sizes and of the cost of the extra writes (a lease of 1 on the receive pools
  doubles the synced writes there).
* An independent review. Known issue #1 stays Critical until a witness with a real independence guarantee
  is in use and the whole protocol has been reviewed.
