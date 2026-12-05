# Trust Fabric: entropy model

Status: experimental, unaudited. Implemented in `crates/cybermesh-entropy`.

Information-theoretic protocols spend secret material that two parties provisioned ahead of
time. Spending any of it twice voids the guarantee, so the crate's job is "each byte at most
once, across crashes and restarts".

## Kinds of randomness

| Provenance | Meaning | Accepted |
|---|---|---|
| `ProvisionedShared` | secret bytes provisioned to both parties out of band | yes |
| `QuantumShared` | shared secret key from a QKD system | yes |
| `LocalSecret` | uniform secret bytes only this party has | yes, never as a shared pad |
| `Pseudorandom` | deterministic expansion of a short seed | refused |
| `Public` | known to others | refused |

The crate cannot verify provenance (NIST SP 800-90B states that its entropy-estimation methods rest on
statistical assumptions and "should not replace in-depth analysis" of the noise source; `literature-review.md`): it records the operator's declaration and refuses the
declarations that cannot support an information-theoretic claim. Locally generated randomness
does not become shared secret randomness between remote parties by being stored in a pool.
Encryption and authentication material live in separate pools (`Purpose`), and a reservation
says which, so a MAC layer can refuse pad bytes.

## Authentication slots

A pool of purpose `SlottedAuthentication` is used only in 32-byte slots, a key half then a pad half
(`design-auth-slots.md`). It accepts material only in whole slots, offers `reserve_slot`, `peek_slot`
and `burn_slots_to` instead of reads at arbitrary offsets and lengths, keeps its cursor on a slot
boundary (witness floors are rounded up to one) and refuses a slot with either half all zero.

## Spending a byte

1. Take an exclusive file lock (cross-process) and a mutex (threads).
2. Advance the cursor past the region and **sync it first** (write-ahead).
3. Read the region, overwrite it with zeros, sync.
4. Return a `Reservation`: owns the bytes, zeroized on drop, not `Clone`, redacted `Debug`.

| Event | Result |
|---|---|
| crash after step 2 | the region is burned, never reissued (tested) |
| torn cursor write | the cursor has two alternating checksummed slots; the older one survives |
| old cursor restored | any region holding an erased word is refused (`Burned`, fail closed), however a reservation cuts the erased stretch, so nothing issued before is issued again (tested; `design-erased-words.md`) |
| both cursor slots damaged, cursor beyond the pool, wrong pool id | refuse to open |
| a crash or an error during a replenishment | the batch is committed whole or not at all, and repeating the call with the same offset adds it once (crash injection at each step, tested; `design-replenish.md`) |
| pool exhausted | `Exhausted`, nothing spent; `needs_replenishment(low_water)` says when to top up |
| two handles or processes | serialised by the file lock; a test shows duplicates appear without it |

Files are created `0600`; opening a group- or world-accessible pool is refused.

## Reading without spending

`Pool::peek_unspent(offset, len)` returns unspent bytes **without consuming them**, so a party can
verify a message its peer authenticated with material the peer took from *its* copy of the pool
(`transport-protocol.md`, resync). It refuses anything below the cursor (`AlreadySpent`), beyond the
provisioned material (`OutOfRange`) and any erased region (`Burned`). **It is for verification
only:** the bytes it returns are still unspent, so a later `reserve` hands them out again, and
using them as a pad or key for sending would reuse material the peer has already used (a test
shows the same bytes coming back). Nothing in the type system prevents that misuse.

## What it does not do

* A restore of the whole pool directory from a backup brings the erased material back and cannot
  be detected locally. With a live, honest peer the transport detects a one-sided restore and
  burns past it, but a restore of both parties goes unnoticed (tested; `known-issues.md` #1).
  Defence: no backups of pool directories, or an external monotonic counter.
* Replenishment (`design-replenish.md`) is atomic only as far as the platform's sync keeps its
  promises; nothing has been tested against power loss. A batch is named by the offset at which it
  starts, and the caller must keep that offset with the batch: a caller that has lost it cannot tell
  whether its batch is in. Bytes an interrupted replenishment left past the committed end are used
  only if they are the start of the same batch; other bytes there are kept until
  `discard_uncommitted`, which an unwitnessed pool refuses when they may be erased material.
* It manages one party's copy. Peers must consume matching offsets in the same order and append
  the same replenishment; nothing here synchronises them.
* Erasure is a file overwrite. Journaling file systems, snapshots and flash wear levelling can
  keep old copies. Pools are not encrypted at rest.
* A pool that is not slotted is used in whole 8-byte words: material, reservations (8 bytes to
  16 MiB), reads and the cursor are multiples of 8, and a region holding a word that is all zero
  reads as erased (probability 2^-64 per word by chance; `design-erased-words.md`). Material starts
  at file offset 32, so an erasure that storage cuts at a sector or page leaves whole words; storage
  that tears a sector is not covered. After a
  rollback of the cursor file an unwitnessed pool does not notice or count it: each reservation
  into the spent stretch fails with `Burned` until the cursor has passed it.
* Entropy accounting counts bytes, not an entropy estimate of their source.
* Needs Rust 1.89 (`File::lock`).
