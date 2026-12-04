# Design: one role for every authentication position (known issue #3)

Status: **proposed; nothing here is implemented.** Experimental, unaudited. The argument in section 4
has had no outside review and is not machine checked. Nothing here changes the status of any known
issue.

## 1. The problem

A receiver reads key material at offsets that a message names or that its own cursor gives, and
interprets the bytes according to the **type of the message it is checking**. The sender may have used
the same bytes in another role:

| Receiver reads | Sender may have used those bytes as |
|---|---|
| 32 bytes at its cursor, as hash key and pad of a hello | the pads of two records (among other pairs) |
| 32 bytes at **any byte offset** at or past its cursor (within `max_burn` and the pool), as key and pad of a sync response | parts of up to three earlier items: record, finished, hello or sync pads and hash keys |

The first row needs a receiver that has fallen behind. So does the second, but there the offset is
taken from the not yet authenticated response, so it need not fall on a boundary of anything the
sender did. The union bound of `authentication.md` assumes that each position has one role, so it
covers neither row. For the first row there is an unproved estimate; for offsets that cut across
pads there is none. No attack is known, and none has been shown to be impossible.

## 2. Proposal: fixed authentication slots

The authentication pools of the transport are used in **slots of 32 bytes**, starting at offset 0.

```text
slot at offset 32 k:   bytes  0..16  key half
                       bytes 16..32  pad half
```

| Use | Key half | Pad half | Bytes spent |
|---|---|---|---|
| Hello | session hash key `r` of this direction | hello pad | 32 (today 32) |
| Finished | spent, never used | pad under `r` | 32 (today 16) |
| Record | spent, never used | pad under `r` | 32 (today 16) |
| Sync response | one-time key | one-time pad | 32 (today 32) |

Rules:

1. Every use of an authentication slot spends the whole slot in one operation. A resync burn spends
   whole slots.
2. The offset **actually returned** by a reservation is checked, not a cursor read beforehand: the
   pool can move its cursor under its own lock (a rollback seen under a live handle). A reservation
   off a boundary is refused, or the pool gains a reservation that aligns itself. A receiver also
   requires that the slot it spends has the offset of the slot it checked.
3. A cursor off a boundary (a witness restore with an odd lease, `discard_rest`, a floor capped at a
   pool's size, then replenished) is burned forward to a later boundary before it is used or
   reported, on receive pools too. A burn is at least 8 bytes, so it can skip one more slot.
4. `Endpoint::new` requires the witness lease of a send authentication pool to be 1 or a multiple of
   32, as it already requires 1 of receive pools.
5. A sync response whose send or receive authentication cursor is not a multiple of 32 is refused
   before any material is read.
6. Bytes after the last whole slot of a pool are not used until replenishment completes the slot.
7. Room checks count slots: sealing a record needs 32 authentication bytes.
8. The transport's authentication pools are used for nothing else. Share dealing takes blocks of
   another layout from pools of the same purpose, so this needs a separate purpose or a layout marker
   in the pool header; a rule in the documentation alone cannot be enforced.
9. Each half of a slot is refused if it is all zero (today only a wholly zero region is).

With these rules a position is a key half or a pad half by its offset alone, for sender and receiver
alike.

## 3. Cost

| | Today | With slots |
|---|---|---|
| Authentication bytes per record | 16 | 32 |
| Initiator's handshake | 48 | 64 |
| Responder's handshake | 32 | 32 |
| Sync response | 32 | 32 |

Encryption pools are unaffected. For 64 KiB records the extra 16 bytes are negligible beside the
encryption pad; a stream of very short records goes from 24 to 40 bytes of material per record. The
record's key half is wasted on purpose: it is what a lagging receiver finds where it expects a key, and
it was never used for anything.

Message formats keep their shape. The protocol version changes, because the two sides must agree on
the layout; pools in use cannot carry over without a resync that aligns them. Nothing is released, so
no migration is planned.

## 4. Security argument

Assumptions: pool bytes are uniform, secret and independent of one another, across the four pools and
replenished material; the sender uses each pad half for at most one tag (no restore, known issue #1);
the rules of section 2 hold.

The sender's tags are `t = H_k(m) xor P`, each with its own pad half `P`. The tags are therefore
independent of all key halves, whatever their keys and messages were.

A forged check takes a pad half `P` and a key `x` that is a key half: of the same slot (hello, sync
response) or of an earlier hello slot (`r`, for finished and records). It accepts `(m', t')` if
`t' = H_x(m') xor P`. There are three cases:

| What the sender did with `P` | Accepting means | Probability over the unseen keys |
|---|---|---|
| tagged `m` under the same `x` | `H_x(m') xor H_x(m) = t' xor t`, with `m' != m` | at most `(n+1)/2^128`, almost-XOR-universality |
| tagged `m` under another key half `k` | `H_x(m') = t' xor t xor H_k(m)`; `x` and `k` are independent | at most `(n+1)/2^128`: for each `k`, a non-constant polynomial in `x` |
| nothing | `P` is unseen and uniform | `2^-128` |

`n` is the number of blocks of the longer message involved. `m' != m` in the first row holds for a
forgery: domain strings separate the message types, and records carry session, direction and sequence
number. With every failed check answering the same refusal, the union bound over `q` attempts is
again `q (n+1) / 2^128`, now without the condition that sender and receiver use a position in the same
role, which the layout guarantees as far as roles can differ: a pad half is never a key, and a key
half is never a pad.

## 5. Alternatives

| Alternative | Why not proposed |
|---|---|
| Separate pools for handshake and sync material (32-byte slots there, 16-byte record pads elsewhere) | Keeps records at 16 bytes, but needs six pools per pair instead of four, a new sync message, a second thing that can run out, and still needs the alignment rule |
| One long-lived hash key per direction, every position a pad | Cheapest, but needs a new stored secret outside the erasing pools, and one reused pad (#1) would reveal a key that never changes |
| Keep the layout and prove a bound for mixed roles | Offsets that cut across pads leave no clean polynomial to bound |
| Require sync offsets to be multiples of 16 only | Removes the fragments, leaves whole record pads read as keys |

## 6. Order of work

1. This design, and the corrected description of the gap in `authentication.md`.
2. Slots in the pools and the transport: one reservation per slot (needs a way to tag and verify with
   the pad half of a 32-byte reservation), the rules of section 2, a version bump, and tests that fail
   when any rule is removed.
3. Then catch-up from the hello (`design-peer-sync.md`, section 3).

The bounded TLA+ model counts abstract slots and has no notion of roles or byte offsets, so it neither
shows this problem nor checks this fix.
