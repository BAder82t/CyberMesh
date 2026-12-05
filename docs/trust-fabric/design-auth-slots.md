# Design: one role for every authentication position (known issue #3)

Status: **implemented** in `cybermesh-entropy` and `cybermesh-transport`. Experimental, unaudited. The
argument in section 4 has had no outside review and is not machine checked, so no known issue is
closed by this.

## 1. The problem

Before slots, a receiver read key material at offsets that a message named or that its own cursor
gave, and interpreted the bytes according to the **type of the message it was checking**. The sender
could have used the same bytes in another role:

| Receiver read | Sender could have used those bytes as |
|---|---|
| 32 bytes at its cursor, as hash key and pad of a hello | the pads of two records (among other pairs) |
| 32 bytes at **any byte offset** at or past its cursor (within `max_burn` and the pool), as key and pad of a sync response | parts of up to three earlier items: record, finished, hello or sync pads and hash keys |

The first row needed a receiver that had fallen behind. So did the second, but there the offset was
taken from the not yet authenticated response, so it need not fall on a boundary of anything the
sender did. The union bound of `authentication.md` assumes that each position has one role, so it
covered neither row. For the first row there was an unproved estimate; for offsets that cut across
pads there was none. No attack was known, and none had been shown to be impossible.

## 2. Fixed authentication slots

The authentication pools of the transport are used in **slots of 32 bytes**, starting at offset 0.

```text
slot at offset 32 k:   bytes  0..16  key half
                       bytes 16..32  pad half
```

| Use | Key half | Pad half | Bytes spent |
|---|---|---|---|
| Hello | session hash key `r` of this direction | hello pad | 32 (before: 32) |
| Finished | spent, never used | pad under `r` | 32 (before: 16) |
| Record | spent, never used | pad under `r` | 32 (before: 16) |
| Sync response | one-time key | one-time pad | 32 (before: 32) |

**The pool keeps the layout**, so it does not depend on each caller keeping it. Slots belong to a
separate pool purpose, `SlottedAuthentication`:

1. Only whole slots are offered: `reserve_slot` and `peek_slot`. `reserve` and `peek_unspent` are
   refused, and share dealing, which uses another layout, refuses the purpose.
2. Material is accepted only in whole slots (`create`, `replenish`), and the committed length of
   the pool is a whole number of slots. Bytes past it (a torn replenishment) are not counted
   (`design-replenish.md`).
3. The cursor stays on a boundary: reservations are whole slots, burns must end on a boundary, and
   witness floors are rounded up to one, whatever the lease. A cursor found off a boundary is
   corrupt state and the pool is refused.
4. A slot with either half all zero is refused as erased. The two halves are handed out marked as
   key and pad, and the MAC layer refuses either in the other's role. Bytes read without spending are
   not marked: there the role rests on the transport.

**The transport adds:**

5. Every message takes one slot in one operation, and a hello announces the offset actually issued.
6. A receiver spends the slot it checked: the offset must be the same, and the tag is verified again
   on the bytes issued.
7. A sync response whose send or receive authentication cursor is not a multiple of 32 is refused
   before any material is read.
8. Sealing a record needs a free slot, checked before anything is spent.

With these rules a position is a key half or a pad half by its offset alone, for sender and receiver
alike.

## 3. Cost

| | Before | With slots |
|---|---|---|
| Authentication bytes per record | 16 | 32 |
| Initiator's handshake | 48 | 64 |
| Responder's handshake | 32 | 32 |
| Sync response | 32 | 32 |

Encryption pools are unaffected. For 64 KiB records the extra 16 bytes are negligible beside the
encryption pad; a stream of very short records goes from 24 to 40 bytes of material per record. The
record's key half is wasted on purpose: it is what a lagging receiver finds where it expects a key, and
it was never used for anything.

Message formats keep their shape. The record and handshake version became 2 and the sync version 4,
because the two sides must agree on the layout (since raised to 3 and 5 for whole-word encryption
pools, `design-erased-words.md`). Authentication pools must be provisioned with the new
purpose; nothing is released, so there is no migration.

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
again `q (n+1) / 2^128`, without having to assume that sender and receiver use a position in the same
role: the layout guarantees it as far as roles can differ: a pad half is never a key, and a key
half is never a pad.

## 5. Alternatives

| Alternative | Why not proposed |
|---|---|
| Separate pools for handshake and sync material (32-byte slots there, 16-byte record pads elsewhere) | Keeps records at 16 bytes, but needs six pools per pair instead of four, a new sync message, a second thing that can run out, and still needs the alignment rule |
| One long-lived hash key per direction, every position a pad | Cheapest, but needs a new stored secret outside the erasing pools, and one reused pad (#1) would reveal a key that never changes |
| Keep the layout and prove a bound for mixed roles | Offsets that cut across pads leave no clean polynomial to bound |
| Require sync offsets to be multiples of 16 only | Removes the fragments, leaves whole record pads read as keys |

## 6. Order of work

1. Done: this design, and the corrected description of the gap.
2. Done: slots in the pools and the transport, a version bump, and tests of the rules.
3. Next: catch-up from the hello (`design-peer-sync.md`, section 3).

The bounded TLA+ model counts abstract slots and has no notion of roles or byte offsets, so it
neither showed this problem nor checks this layout.
