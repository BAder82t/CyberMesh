# Design: atomic replenishment of the entropy pools

Status: **implemented in `cybermesh-entropy`, with the strict rule for tails (section 13).**
Experimental, unaudited. The claims rest on tests with crash injection, not on a model or a review, and
nothing has been tested against power loss. The gap was listed under known issue #1 (`known-issues.md`,
end of section 1). Nothing here closes issue #1 or changes its severity.

## 1. The gap

Before this change, `Pool::replenish` appended a batch of material to the pool file and synced it.
Capacity was the length of the pool file minus its header (for a slotted pool, rounded down to whole
slots). A crash or power loss during the append can leave any part of the batch on disk, and **that
part was counted as capacity and could be issued**. Depending on the file system, the new length can
also cover bytes that read as zeros. The caller could not tell how much landed:

* Appending the batch again put its first bytes in the pool twice: pad reuse in an encryption pool,
  reused key and pad halves in an authentication pool. Everything after them was shifted against the
  peer's copy.
* Not appending it again left a partial batch where the peer, whose append succeeded, held all of
  it, and the next batch was shifted.

What existed did not cover a crash. A replenishment that *returned* an error cut the file back to its
length before the call. A slotted pool dropped a partial slot at the end before appending, but the
whole slots of a torn batch stayed and were counted, so a slotted pool repeated them too. And a caller
had no way to say *which* batch it was retrying, so a second retry, or a retry from another process,
appended again even when the first one had landed.

## 2. Requirements

1. After a crash at any point, a pool counts either all of a batch or none of it.
2. A caller that does not know whether an attempt committed can repeat it with the same arguments, any
   number of times and from any process, and the batch ends up in the pool exactly once.
3. Replenishment only adds bytes past the end of what the pool file holds; it never overwrites a byte
   that is there. Erased regions therefore stay erased, whatever the cursor record says. An explicit
   discard (section 3.3) is the only way to remove uncommitted bytes.
4. The committed material of a pool is a prefix of the sequence of batches it was given: no gap, no
   repeat, no shift. Two peers given the same sequence differ at most by whole batches missing at the
   end of one of them.
5. The witness rules stay true: no floor lies beyond the committed end except after a rollback.

## 3. Proposal: a committed length in the cursor record, and batches named by their offset

### 3.1 Format

```text
pool file     header (26 bytes) | committed material | uncommitted tail (normally empty)
cursor file   two 32-byte slots, written alternately:
              seq u64 | cursor u64 | committed u64 | check
              check = first 8 bytes of SHA-256("cybermesh-entropy cursor v2", pool id, seq, cursor, committed)
```

* Capacity is `committed`, read from the record, never from the file length. Bytes past it form an
  **uncommitted tail**: never counted, never issued.
* The cursor and the committed length are one record. Every write (reservation, burn, replenishment)
  carries both, so a torn write falls back to a slot in which the two agree. A slot with
  `cursor > committed`, or, for a slotted pool, either value off a slot boundary, is corrupt state.
* `open` refuses a pool file shorter than `header + committed`.
* New header magic values for the unwitnessed and the witnessed format, so that each version refuses
  the other's pools by their header instead of by a failed checksum.
* `stats` reports `committed` as the capacity. `Pool::uncommitted_len` reports the length of an
  uncommitted tail, so an operator can see that one exists.

### 3.2 Replenishing

```text
replenish(at, batch) -> Appended | AlreadyPresent
```

`at` is the offset at which the batch starts, and it is the same for both peers. It belongs to the
batch like its bytes do: whatever delivers a batch to a party names the pool and `at`. A caller that
retries uses the `at` it had before the first attempt, never a capacity read afterwards.

```text
R0  refuse: an empty batch; for a slotted pool, a batch or `at` not in whole slots; at + len overflowing
R1  lock (mutex, then the file lock on the cursor file); settle a witnessed pool
R2  read the record (seq, cursor, committed)
      at + len <= committed:  compare the batch with what is unspent of [at, at + len)
                              equal, or nothing unspent: rewrite the record unchanged as seq + 1,
                                                         sync, return AlreadyPresent
                              different:                 NotThisBatch, nothing written
      at != committed:        CapacityMismatch { at, committed }, nothing written
R3  tail = pool file past header + committed
      longer than the batch, or not equal to its start:  UncommittedTail, nothing written
R4  append the part of the batch past the tail; sync data and length
R5  write the record (seq + 1, cursor, committed + len); sync          <- the commit point
R6  settle a witnessed pool (burn up to a floor the new material now reaches); unlock
```

* An error reported during R4 cuts the file back to its length before the call. Nothing is cut once
  R5 has started: the record may have landed, and cutting would leave a pool shorter than its record.
* Rewriting the record on `AlreadyPresent` makes the commit durable in the case where an earlier sync
  of it reported an error after the write reached the cache.

### 3.3 Discarding a tail

```text
discard_uncommitted() -> bytes dropped
```

Under the lock, after settling: overwrite the tail with `0xff`, sync, cut the file to
`header + committed`, sync. The overwrite is never zeros, so a discard cut short by a crash does not
leave a tail that looks erased.

On an **unwitnessed** pool it refuses (`TailMayBeErased`) when the tail, **together with the 7 bytes
before it**, contains a run of 8 or more zero bytes. A tail with spent bytes in it is what a
rolled-back record leaves (section 8), and appending its batch again would bring them back. Spent bytes
in a tail always join such a run: everything below a cursor is erased, and the reservation or burn that
crossed the older end erased bytes on both sides of it, at least 8 in all. Counting only the tail would
miss a reservation that crossed the end by fewer than 8 bytes, which was possible until pools were used
in whole words (`design-erased-words.md`); the wider count is kept as a second line. Uniform material contains such a run
with probability about `n / 2^64` over `n` bytes; a foreign tail that starts with zero bytes right after
a fully spent end is refused as well (section 14). A witnessed pool may discard any tail, because its
floor burns whatever was issued, as far as the witness is independent of what was rolled back.

## 4. Crash at every step

| Crash | On disk after restart | Capacity | Retry with the same `at` and batch |
|---|---|---|---|
| before R4 | unchanged | old | appends it |
| during R4 | any part of the batch past the old end, or a longer file reading zeros | old | a part of the batch: the rest is appended and committed. Other bytes: `UncommittedTail`; discard, then retry. Zeros: the same on a witnessed pool; an unwitnessed pool refuses the discard (section 13) |
| after R4, before R5 | the whole batch as a tail | old | nothing left to append; committed |
| during R5 | the slot being written is the older one, so the current slot survives | old | as the row above |
| R5 written, durability unknown | either slot | old or new | `Appended` or `AlreadyPresent` |
| after R5, during or after R6 | committed; an unfinished burn is redone by the next settle | new | `AlreadyPresent` |

Reservations and burns keep their order (witness, then record, then read and erase). The only change
there is that their record carries the committed length forward.

## 5. Retry by a caller that cannot tell

| Caller sees | Meaning | Next step |
|---|---|---|
| `Appended` or `AlreadyPresent` | the batch is in the pool, once | done |
| an I/O error, or the process died | unknown | call again with the same `at` and batch, from any process |
| `UncommittedTail` | bytes past the end are not this batch's start: an earlier attempt with other bytes, a file system that left zeros, or a rolled-back record | establish which; `discard_uncommitted`, then retry |
| `CapacityMismatch { at, committed }` | `committed < at`: an earlier batch is missing here. Otherwise the batch overlaps others | stop; nothing was written |
| `NotThisBatch` | the region holds other bytes | stop; the plan or the material differs |

A caller that replays its whole provisioning log after a restart gets `AlreadyPresent` for every batch
already in the pool. What the caller must keep is `at` with each batch until a call has succeeded. A
caller that has lost it can only compare capacities with the peer (section 11). When every byte of a
batch has been spent there is nothing left to compare, and the offset alone is taken as evidence.

## 6. Two processes sharing a pool

* R1 to R6 run under the file lock that already serialises reservations, so no reservation sees a
  half-committed batch, and a second caller replenishing the same batch waits, then finds it present.
  Two threads racing on one batch get one `Appended` and one `AlreadyPresent`.
* No handle caches the capacity: every operation reads the record. A process that opened the pool
  before a replenishment sees the new material at its next operation.
* The pool file is extended in place and never replaced, so every process keeps reading and erasing
  the same file (this rules out the rename alternative of section 12).
* A witnessed pool is held by one handle at a time (its witness claim is exclusive), so this concerns
  unwitnessed pools.
* Not covered here: two endpoints reserving from one pool set interleave their messages and
  desynchronise the pair (known issue #2, lanes in `design-peer-sync.md`).

## 7. Witnessed pools

* Floors are capped at the committed length when they are raised, and a replenishment does not write
  the witness. A crash during a replenishment leaves the committed length unchanged, so it cannot
  leave a floor beyond the end. The rule in `Pool::attach` that a floor beyond the pool end shows an
  older copy now compares with a length that moves only forward and only at a commit, where today it
  is the file length.
* A torn record write falls back to the previous slot. Every floor in force was raised with a
  committed length no larger than the one that slot holds (a replenishment raises no floor before its
  commit), so a crash alone produces no restore evidence.
* A copy restored from before a replenishment: its floor lies beyond its committed end, so the restore
  is counted and the pool burned to its end. When the batch is appended again at the same `at`, R6
  burns it up to the floor before anything can be issued (today that burn waits for the next
  operation).
* Receive pools keep their lease of 1; nothing about leases changes.

## 8. Rollback of the record

The record moves backwards only when something outside the crate restores it (a backup, a disk that
loses synced writes). A torn write falls back by at most the operation in progress, which had not
returned.

| Rolled back | Unwitnessed | Witnessed |
|---|---|---|
| The whole pool directory | as known issue #1: undetected, spent material comes back | burned to the floor, as far as the witness is independent |
| The cursor file alone (old record, current pool file) | The cursor goes back over erased regions: `Burned`, fail closed, as today. The committed length goes back too, so later material becomes a tail. Its spent part is zeros, so a retry of its batch is refused (R3) and so is a discard: the material is lost to this pool and never reissued. A tail with nothing spent in it can be discarded and appended again | counted as a restore when a floor had passed the older end, also under an open handle; a batch appended again is burned up to the floor |
| The pool file alone | shorter than `header + committed`: refused at open. Same length: erased regions come back next to a cursor that stays past them, so they are not reissued; their secrecy is issue #5 | the same |

Requirement 3 is what keeps erasure meaningful here. If a replenishment could overwrite a tail, a
rolled-back record plus a batch supplied again would write spent bytes back where they had been erased,
and they would be issued again.

## 9. Slotted pools

* `committed` and `at` are multiples of 32 and batches are whole slots. The record refuses anything
  else.
* The rule that drops a partial slot before appending goes away: a part slot left by a crash is part of
  the uncommitted tail and handled like any other tail. Whole slots of a torn batch are no longer
  counted either.
* `reserve_slot`, `peek_slot` and `burn_slots_to` are bounded by the committed length.

## 10. Existing pools

Pools of the earlier format (magic values `CMEPOOL1` and `CMEPOOLW`, 48-byte cursor file) are refused
at open with `OldFormat`, and there is no migration. Nothing has been released, and the earlier format
cannot tell committed material from a torn tail, so taking its file length as the committed length could adopt
the very tail this change is about. If old pools ever had to be kept, an explicit upgrade that takes the
committed length from an operator, who has compared it with the peer, would be the way. It is not
proposed.

## 11. How the two peers learn their capacities differ

**What changes.** By requirement 4, two peers given the same sequence of batches differ only by whole
batches missing at the end of one side, and at every offset both hold they hold the same byte. A
difference in capacity then costs availability, not secrecy. Today a crash can turn it into a shift,
which shows as failed tags or malformed frames, after repeated pad bytes may already have been sent.

**At provisioning.** Every batch names its `at`, so a side that missed a batch is told when the next
one arrives: `CapacityMismatch` with `committed < at`. Appending each batch at the **receiving** side
of its direction first means a sender never uses material its peer does not yet hold.

**At run time, today.** No message carries a capacity. A sender using material past the receiver's
committed end makes the receiver fail as if it had run out: `Exhausted` on a hello or on a record's
authentication slot (nothing spent), `Exhausted` from the encryption pool after a record's
authentication slot was spent (the session ends), or `ResyncExceedsPool` in a resync. The sender is
left ahead, and resync (later, catch-up from the hello) heals that once the short side has appended
the missing batch.

**Not proposed here**, suggested for the peer-sync work:

* a distinct receive-side error for material past this side's end instead of `Exhausted`, with the
  encryption pool checked before a record's authentication slot is spent (no change to messages);
* the committed lengths of all four pools in the authenticated sync response (a sync version change),
  so that a resync names the difference per pool.

Until then an operator compares `stats().capacity` on both sides out of band. Nothing checks that the
two sides hold the same **bytes**. A one-time tag over a batch, made with fresh authentication
material, might confirm that without revealing the batch; it has not been designed.

## 12. Alternatives

| Alternative | Why not proposed |
|---|---|
| The committed length in a separate file | Two records to keep consistent and a third file that can be lost or restored on its own. One record holding cursor and length cannot disagree with itself |
| Write a new pool file and rename it over the old one | Atomic, but copies the whole pool for every batch (a second copy of all unspent material on disk, issue #5), and a process holding the old file keeps reading and erasing it: its erasures miss the new file and it never sees the new material. It still needs a batch identity for retries |
| One file per batch, committed by rename | Atomic and idempotent by batch number, and a spent batch's file could be deleted. But reads cross files, a directory restore can add or drop whole batches, and the format change is larger. Worth revisiting if pools grow large enough for that to matter |
| An intent record written before the append | Redundant: the committed length already says where a tail starts |
| A digest of each batch in the record, to recognise a retry | A hash of pad material that stays on disk after the material is erased reduces its information-theoretic secrecy. The offset and a comparison with the unspent bytes do the same job |
| Keep the append; an operator compares capacities before retrying | Not atomic: a torn batch is counted and issued |
| Cut any uncommitted tail at the next replenishment | Section 13 |

## 13. The trade-off: a strict rule for tails

The one real choice is what a replenishment does with an uncommitted tail.

| | Strict rule (proposed) | Cut the tail |
|---|---|---|
| A crash left part of the batch (the usual outcome) | the retry appends the rest | the retry rewrites it |
| A crash left zeros or other bytes past the old end | `UncommittedTail`; `discard_uncommitted`, which an unwitnessed pool refuses for a run of 8 zero bytes (section 3.3), so a person must then cut the file or replace the pool | handled without anyone noticing |
| The record rolled back alone, an earlier batch supplied again | refused; erased material stays erased | the batch is written back over erased regions and those bytes are issued again |
| Code | one comparison and one extra call | simplest |

Proposed: the strict rule. It costs a manual step after an uncommon crash outcome on unwitnessed pools,
and leaves no way to reuse material through the crate's own calls. Which file systems leave zeros after
a crash, and how often, has not been measured here.

## 14. What stays uncovered

* **Storage that reorders, drops or invents synced writes.** The ordering rests on the platform's sync.
  Tests inject crashes at step boundaries and build the file states a crash can leave; nothing has been
  tested against real power loss. A disk that loses the batch but keeps the record leaves a pool
  shorter than its record (refused) or reading zeros (`Burned`); other substituted bytes would be issued
  and fail against the peer's copy.
* **A sync that reports an error.** The data may sit in the cache and not on disk. The retry path
  rewrites and syncs the record, which narrows this. A later operation of the same process can still
  raise a witness floor on a commit that is then lost; a restart counts that as a restore and burns
  (no reuse, but a false alarm).
* **The caller's side.** A lost `at`, or the same wrong `at` or wrong bytes given to both peers. Nothing
  checks that the peers hold the same bytes.
* Restores of a whole unwitnessed pool directory, and witnesses that are rolled back with the pool
  (known issue #1).
* **Erasure.** Tails, discarded bytes and cut-off bytes are overwritten or freed, not securely erased
  (issue #5).
* **Creation.** `Pool::create` is unchanged: a crash during it leaves files that have to be removed by
  hand. Nothing has been issued from them.
* **Replenishment as an oracle.** A batch is compared with the unspent material where it would lie, so
  whoever can call `replenish` can test guesses of unspent bytes one at a time. It must be reachable only
  by parties trusted with the material; a process that can call it can normally read the pool file too.
* **False refusals.** On an unwitnessed pool spent to within 7 bytes of its end, a discard refuses a
  foreign tail that starts with zero bytes (about 1 in 256 for random bytes); someone then has to cut
  the file by hand.
* **An older gap, found while reviewing this change.** After a cursor was rolled back, a reservation
  that lay wholly in erased bytes was refused (`Burned`), but one that started in them and ran past
  their end was issued with the erased zero bytes in it (tested by hand: `00 00 00 00` then fresh bytes).
  It predated this change and is closed by `design-erased-words.md`.
* Peers do not exchange capacities (section 11).
* The bounded TLA+ model (`formal-model.md`) has no replenishment; the claims here rest on tests.
* No outside review (section 17 is a review made during development). Known issue #1 stays Critical
  and open.

## 15. Tests

`cybermesh-entropy`, `replenish_tests.rs`, written before the code; existing tests were moved to the new
call.

* Crash injection (`Crash`, replacing the single `tear_append` flag) in R4 with an error reported and
  with the process dying, after R4, during R5 (half a record slot written), after R5 with an error
  reported, and after R5 with the process dying. For each step and each kind of pool: reopen, check
  capacity and content, retry, check that the batch is present once.
* Tails as a crash can leave them, written directly: none, a part of the batch, the whole batch, zeros,
  other bytes, longer than the batch.
* Retries: repeated, from a second handle, from a second thread racing the first (exactly one
  `Appended`), after a reopen, and a replay of a whole provisioning log.
* Rollback: the cursor file restored alone, unwitnessed and witnessed, and under an open witnessed
  handle; a discard over erased bytes refused on the unwitnessed pool, including bytes a reservation
  carried across the older end, and on a witnessed pool those bytes never issued again. (These tests
  crossed the end by 1 to 7 bytes until pools were used in whole words; they now cross by whole words.)
* Discard: a foreign tail after a pool spent to its end; a discard cut short by a crash finished later.
* A cursor record whose sequence number is exhausted: refused, no panic, nothing appended.
* Witnessed pools: crash-only runs never count a restore, and no floor passes the committed end.
* Slotted pools: all of the above at slot granularity.
* A randomised run of batches, crashes, retries, reservations and reopens over material in which every
  8-byte word is distinct and no byte is zero: no offset and no word is issued twice, no erased byte is
  issued, and the committed content is always a prefix of the batch sequence.
* Pools of the earlier format refused.

Each of these changes to the code makes at least one test fail (checked by applying each and running
the tests): capacity taken from the file length (the gap of section 1, 14 tests), a tail cut instead of
refused (section 13, 5), `at` ignored (8), the record written before the batch (4), and undoing each
fix of section 17 (1 each). Since pools are used in whole words, the first fix of section 17 can no
longer be reached through the pool's calls; it is tested on a pool file changed by hand.

## 16. What was built

| Where | Change |
|---|---|
| `cybermesh-entropy` | the record with the committed length (`cursor v2`), new magic values, `replenish(at, batch) -> Replenished`, `uncommitted_len`, `discard_uncommitted`, capacity from the record, checks at open, the errors `CapacityMismatch`, `NotThisBatch`, `UncommittedTail`, `TailMayBeErased` and `OldFormat` |
| `cybermesh-transport` | test call sites, and the replenishment sentence in `transport-protocol.md`. No message changes |
| Documentation | `entropy-model.md`, `design-auth-slots.md`, the replenishment paragraph of known issue #1 (the issue stays open), this file |

## 17. Review during development

One independent review of the code and this document found the following; each is fixed and has a test
that fails without the fix.

| Finding | Fix |
|---|---|
| The discard guard looked at the tail only. A reservation that crossed the older end by fewer than 8 bytes left fewer than 8 zeros there, so after a rollback of the cursor file the tail could be discarded and its batch appended again, and those bytes were issued a second time | The run is counted from 7 bytes before the tail (section 3.3) |
| A cursor file rolled back under an open witnessed handle made `settle` write a cursor past the committed end, after which the pool was refused for good | `settle` never burns past the committed end; the rest waits for the material |
| A discard cut short after its overwrite left a tail of zeros, which an unwitnessed pool then refused to discard | The tail is overwritten with `0xff` |
| A forged record with the largest sequence number made the next write overflow (a panic in debug builds, a lost commit in release builds) | Sequence numbers are checked and an exhausted one is refused as corrupt; the commit record is made before anything is written |
| `replenish` compares a batch with unspent bytes and can be used to guess them | Documented (section 14) |
