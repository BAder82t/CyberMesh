# Design: erased material recognised in whole words

Status: **implemented in `cybermesh-entropy` and `cybermesh-transport`.** Experimental, unaudited. The
claims rest on tests, not on a model or an outside review. The gap was found while reviewing atomic
replenishment (`design-replenish.md`, section 14). Nothing here closes known issue #1 or changes its
severity.

## 1. The gap

A pool erases what it spends by overwriting it with zeros. An erased region is recognised by being all
zero, and a reservation whose bytes are **all** zero fails with `Burned`. That is the defence against a
cursor that is older than the pool file: the regions an old cursor names were erased, so they cannot be
issued again.

The test covers only a region that is erased from end to end. A reservation that **starts inside an
erased region and runs past its end** is not all zero, and it is issued with the erased zeros in it:

```text
pool of 64 bytes; copy of the cursor file taken at cursor 0
reserve(16)                    -> [0, 16) issued, then erased
cursor file put back           -> cursor 0
reserve(12)                    -> [0, 12) all zero: Burned, cursor 12
reserve(8)                     -> [12, 20) = 00 00 00 00 11 12 13 14: issued
```

Checked by hand on `main` (`de34d60`). In an encryption pool, those four bytes of the next message are
sent in the clear: the pad there is zero.

## 2. Where it can arise

The cursor must be behind the erasures in the pool file:

| Situation | Affected |
|---|---|
| The cursor file alone is restored or copied back, or storage loses synced writes of the cursor file but not of the pool file | **unwitnessed, unslotted pools** |
| The same, witnessed pool | no: opening burns forward to the witness floor, which lies past everything issued |
| The same, slotted pool | not through reservations, which are whole slots; but an erasure cut short by storage could split a slot (section 3) |
| The whole pool directory restored | no zeros at all, because the erasures are undone: every spent byte comes back (known issue #1, a larger problem) |
| A crash or a torn cursor write | no: a torn write falls back by at most the operation in progress, which had issued nothing |

## 3. Proposal: unslotted pools in whole 8-byte words

Treat an unslotted pool as a sequence of 8-byte **words**, as a slotted pool is a sequence of 32-byte
slots:

1. Material is accepted in whole words: `create` and `replenish` refuse a length, and `replenish` an
   `at`, that is not a multiple of 8.
2. Every reservation and every read without spending is whole words: `reserve(len)` and
   `peek_unspent(offset, len)` refuse a `len` or an `offset` that is not a multiple of 8
   (`InvalidLength`, `OffBoundary`). The minimum stays 8 bytes.
3. The cursor and the committed length are multiples of 8, and a record with either off a word
   boundary is corrupt state. Witness floors are rounded up to a word, as they are rounded up to a slot
   in a slotted pool.
4. **A region with any word that is all zero is refused as erased** (`Burned`), and a reservation
   that meets one keeps its cursor advanced, as today. Today only a region that is all zero is refused.

### Why this closes the gap

* `reserve` returns bytes only after their erasure has been synced; a failed sync drops them. So, as far
  as storage keeps what it acknowledged, **every byte that was ever issued is zero on disk**, in whole
  words, because every reservation is whole words.
* A region that is issued or read is whole words too. If it overlaps a word that was issued, it holds
  that whole word, which is all zero, and it is refused.

No region that holds a byte issued before can therefore be issued again, whatever the cursor record
says and however often it is rolled back. A fresh word is all zero with probability `2^-64`, and is
then refused as erased: safe, and as rare as the false `Burned` of today.

**Erasures that storage cuts short.** Words that were spent but never issued (a crash between the
cursor write and the erasure, or the rest of a region refused as `Burned`) can be offered again after
a rollback of the cursor record. That is not a reuse, as nobody had them, as long as each such word is
either erased whole (and refused) or untouched. A write cut by a crash or a power loss stops at a
sector or page boundary of the file, so the pool's material starts at file offset 32: every 512-byte
sector and every page boundary then falls on a slot and word boundary. With the 26-byte header used
before, such a cut fell 6 bytes into a word, and a word with 6 zero bytes could be issued (found in
review, section 11). This rests on storage writing a sector whole.

## 4. Changes beyond the pool

| Where | Change |
|---|---|
| Transport records | The frame is padded to a multiple of 8 (it already carries zero padding up to its length), so a record spends whole words of encryption pad and none is wasted. A receiver refuses a frame length that is not a multiple of 8 as `Malformed`, before anything is spent, and a frame whose data is longer than the largest record (the padded maximum frame has room for 3 more bytes) |
| Resync | A sync response whose encryption cursors are not multiples of 8 is refused (`BadSync`) before any material is read, as unaligned authentication cursors are today |
| Versions | Record and handshake version 2 to 3, sync version 4 to 5: the two sides must agree on how much pad a record spends, and a hello of another version is refused |
| Pool format | New header magic values, and a header of 32 bytes (6 of them zero) so that material starts on a sector-aligned slot. Pools written by earlier code are refused (`OldFormat`): their history can hold cursors off a word boundary, and a rollback to one of them would reopen the gap. A witness mark off a word or slot boundary is refused at open, before anything is written |
| Trust crate | Nothing in the code: it is given reservations, and its tests already reserve whole words. Callers reserve whole words |

Message layouts do not change. The gap rules of resync (a gap under 8 bytes) become unreachable for
honest peers and stay as checks.

## 5. Cost

A record spends up to 7 more bytes of encryption pad, on average 3.5: a frame of `5 + n` bytes (at
least 8) becomes the next multiple of 8. For 64 KiB records this is negligible. For a stream of the
shortest records, a 1-byte message goes from 8 to 8 bytes and a 4-byte message from 9 to 16. The
authentication pools, in 32-byte slots, spend what they spent before; a slot is now refused if any of its
words is zero, not only a whole half (probability `4 × 2^-64` per slot by chance). No write and no sync
is added. Reading for the
`Burned` test is the read a reservation already makes.

## 6. Alternatives

| Alternative | Why not proposed |
|---|---|
| Refuse a region with a run of 8 zero bytes anywhere | Incomplete: a reservation can cut an erased region so that fewer than 8 zeros remain at its end (`reserve(12)` in section 1, then 4 zeros) |
| Refuse when the first 8 bytes at the cursor are zero, then burn past the whole run of zeros | Incomplete: an erased region shorter than 8 bytes exists at the end of a pool after `discard_rest`, and material appended later follows it directly. Refusing on fewer zeros refuses fresh material far too often (1 in 256 for one zero byte) |
| Round each reservation up to a word inside the pool, burning the rest | Closes the gap like the proposal, but spends more than the caller asked for and hides it; offsets would no longer follow from the lengths a caller reserved |
| **A second copy of the cursor in the pool file**, written before any byte is read, and the larger of the two used at open | Detects a rollback of the cursor file and burns past it, which this proposal does not (it only fails closed, one reservation at a time). But it adds a synced write to every reservation, or a lease that burns material after each restart, and a second record to keep in step, which is the restore witness again inside the pool directory. Section 7 |

## 7. The trade-off: whole words or a second record

| | Whole words (proposed) | Second cursor record in the pool file |
|---|---|---|
| Straddling reservations after a rollback of the cursor file | impossible | impossible |
| Rollback noticed | no: each reservation into the erased stretch fails with `Burned` and moves the cursor past its own region | yes: burned past at open and counted |
| Writes per reservation | unchanged | one more synced write, or a lease that burns up to a lease at each restart |
| Material | up to 7 bytes per reservation | up to a lease per restart if leased |
| Format and protocol | new pool magic, transport versions bumped, lengths in words | new pool format with a second record; no transport change |
| Overlap with the witness | none | a second, weaker witness inside the pool directory |

Proposed: whole words. It closes the gap exactly, adds no writes, and keeps the witness the one
mechanism for rollbacks. A pool that must notice a rollback should be witnessed.

## 8. What stays uncovered

* **A restore of the whole unwitnessed pool directory** (known issue #1): the erasures come back undone.
* **Rollbacks are not noticed on unwitnessed pools.** After the cursor file is rolled back, reservations
  fail with `Burned` until the cursor has passed the erased stretch. In the transport each such failure
  ends a session, and the next resync or handshake moves on. No restore is counted.
* **Storage that loses acknowledged writes of the pool file**, so that issued bytes are not zero on
  disk: they would be issued again after a rollback of the cursor file (as with any lost erasure,
  issue #5). **Storage that tears a write inside a 512-byte sector**, which could leave part of a word
  erased.
* Peers on different versions refuse each other at the handshake; there is no migration, as nothing has
  been released.

## 9. Tests

Written before the code and failing against it (`cybermesh-entropy`, `word_tests.rs`; transport tests in
`session/tests.rs` and `resync/tests.rs`):

* The example of section 1 with whole-word lengths: the reservation that starts in the erased stretch
  and runs past it is refused.
* Every pool purpose that is not slotted, a history of cursors 0, 8, 24, 48, 56 and 88, a rollback of
  the cursor file to each of them, and each reservation length from 8 to 64: every reservation is
  refused or lies wholly past the stretch and holds no zero byte (the material has no zero byte), and
  every read into the stretch is refused.
* A randomised run of reservations, reads, reopens, copies of the cursor file and restores of it alone,
  also under an open handle: no offset is issued twice, and nothing issued or read holds a zero byte.
* An erasure cut at file offsets 512, 1024 and 4096, keeping either part, for plain and slotted pools,
  then a rollback of the cursor file: nothing issued holds a zero byte. It fails with the 26-byte header.
* Lengths, offsets, `at`, records and witness floors off a word boundary refused, including a witness
  mark set off a word by hand, before anything is written; a region with one erased word in the middle
  refused and left spent; pools of both earlier formats refused.
* Transport: every frame from 0 to 24 bytes of data is a multiple of 8 and spends exactly that much
  pad, a record whose frame is not is refused as `Malformed` with the receiver's cursors unchanged, and
  a sync response with an encryption cursor off a word is refused as `BadSync`, and a frame whose data
  is longer than the largest record is refused.

Existing tests that used lengths off a word were moved to whole words. All but two check what they
checked before. Two tests of `design-replenish.md` crossed the committed end by 1 to 7 bytes, which
whole words no longer allow; they now cross by whole words, and the discard's count from before the
tail is tested on a file changed by hand. Undoing each rule makes at least one test fail (checked by
applying each and running the tests): refusing only all-zero regions (4 tests), accepting any length
(1), floors off a word (2), unpadded frames (25), a receiver taking any frame length (1), a sync
response taking unaligned encryption cursors (1), and the 26-byte header (1). The witness-mark and
frame-data checks were written as failing tests first.

## 10. What was built

| Where | Change |
|---|---|
| `cybermesh-entropy` | `WORD_LEN`; whole words for material, reservations, reads, cursors and floors in pools that are not slotted; `Burned` for any erased word; a 32-byte header; witness marks off a boundary refused; magic values `CMEPOOL3` and `CMEPOLW3`, with both earlier formats refused |
| `cybermesh-transport` | frames padded to words, the receive and resync checks, frame data capped at the largest record, record and handshake version 3, sync version 5 |
| Documentation | this file, `entropy-model.md`, `transport-protocol.md`, `design-auth-slots.md`, sections 3.3, 14 and 15 of `design-replenish.md` |

## 11. Review during development

One independent review of the code and this document found the following; each is fixed and has a test
that fails without the fix.

| Finding | Fix |
|---|---|
| With a 26-byte header, sector and page boundaries of the file fell 6 bytes into a word and a slot. An erasure cut there by a crash or power loss, followed by a rollback of the cursor file, let a word or slot with zero bytes in it be issued, in slotted pools too | The header is 32 bytes (section 3) |
| A witness mark off a word was applied at open, which cut a word and left the pool refused for good | Refused at open, before anything is written |
| The padded maximum frame let an authentic record carry 3 bytes more data than the largest record | Refused |
| The argument of section 3 reasoned from a region's first word, which does not cover a first word that was spent but never erased | Restated: an issued word lies whole inside any region that overlaps it |
| Section 5 called the authentication pools unchanged, though a slot is now refused for any zero word | Corrected |
