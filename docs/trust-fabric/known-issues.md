# Trust Fabric: known issues register

Status: experimental, unaudited. The first three issues are **Critical**: until they are closed,
nothing in the Trust Fabric should protect real traffic, and none of it has been tagged or
released. Severity and status in the first three columns are the reviewer's classification; the
other columns say what the repository does today and what would close the item. The package prepared
for an independent review of #1, #2 and #3 starts at `review.md`; no such review has taken place.

| # | Issue | Severity | Status | What exists now | What would close it |
|---|---|---|---|---|---|
| 1 | Complete entropy-pool backup restoration can resurrect consumed secrets | Critical | Partly mitigated for witnessed pools | See below | An external monotonic counter or witness that survives the pool being restored, or a policy and tooling that make restores impossible |
| 2 | Secret-resource synchronisation between peers | Critical | Unresolved | See below | Authenticated, multiplexed agreement on pool offsets, with a defined recovery when parties disagree |
| 3 | Information-theoretic authenticated handshake | Critical | Not demonstrated | A MAC-based handshake with transcript binding (`transport-protocol.md`); a written security statement with a proof sketch, unreviewed (`security-statement.md`), whose forgery bound is machine-checked in Lean for a model of the checks of one direction (`proofs-lean.md`); a symbolic Tamarin model of the protocol, with perfect tags, unreviewed (`proofs-tamarin.md`); Kani harnesses, within stated bounds, for the injectivity of the encoders and the offset arithmetic, unreviewed (`proofs-kani.md`); the package prepared for an independent review is `review.md` (for this issue, `review-transport.md`) | A composable security statement and proof for the whole protocol, and a machine-checked model |
| 4 | Independent verification of entropy provenance | High | Operator-declared | `Provenance` is a label the operator sets; pools refuse pseudorandom and public declarations | Nothing in software can verify it: needs an out-of-band provisioning ceremony and attestation |
| 5 | Secure erasure on SSDs and snapshot-based storage | High | Best effort | Consumed regions are overwritten with zeros and synced | Storage that guarantees erasure (or encrypted-at-rest pools with key destruction) and snapshot discipline |
| 6 | Distributed identity and authentication | High | Pairwise MAC only | Pairwise MACs; an in-memory registry and policy (`trust-policy.md`) | A way to bind identities to pairwise material across many parties and agree on membership |
| 7 | Side-channel resistance | High | Not independently verified | Field multiplication without secret-dependent branches or tables; constant-time tag compare | An independent timing and side-channel review, and constant-time elimination and decoding |
| 8 | Publicly verifiable unconditional authentication | Research | Not provided | Symmetric MACs only: the receiver could forge | Unconditionally secure signature schemes need per-user signing and verification and explicit dispute-resolution trust assumptions (Swanson and Stinson); not implemented |

## 1. Backup restoration

**Restore witness.** A pool can be created with a witness kept outside its directory
(`design-restore-witness.md`). The witness records how far the pool has been spent; the pool burns
forward to it when opened and when it sees its files rolled back under it. Tested: spent bytes are not
reissued after a restore of the pool files, including with a record lost in flight and with both
parties restored (`cybermesh-entropy`, `witness_tests.rs`; `cybermesh-transport`,
`resync/witness_tests.rs`). It protects **only against what does not roll the witness back too**: the
only backend is a file, which a whole-disk rollback or a virtual-machine snapshot takes with it. A
witness on the pool's own file system is refused, so a snapshot of that file system alone cannot take
both; nothing checks that the witness's file system is not rolled back with the pool's by other means
(a different device does not prove it: volumes of one disk or container, btrfs subvolumes and ZFS
datasets can be snapshotted together).

**The transport fails closed on unwitnessed pools.** `Endpoint::new` refuses a lane unless all four
pools are witnessed (`TransportError::Unwitnessed`), because nothing local can tell that an unwitnessed
pool was restored. Combined adversarial runs (restores, crashes, witness faults and a hostile network)
found no reuse with an intact witness, and found reuse when the witness was rolled back with the
pool; the scenarios, the refusals and the recovery procedures are in
`evidence-pad-consumption.md`. The rest of this section describes **unwitnessed** pools, which the
transport now refuses and the tests still use to show why.

A complete copy of a pool directory brings back the cursor **and** the unerased material.
Tested (`cybermesh-transport`, `resync/tests.rs`):

* **The risk is real.** After a full restore the pool offers the pad bytes that were already used
  (`a_restored_pool_hands_out_pad_bytes_that_were_already_used`).
* **One party restored, peer live and honest: detected, and healed for the data, but not
  without a reuse.** The peer's copy is ahead, so the next handshake fails with `OutOfStep` before
  the responder consumes anything. If the restored side then **verifies the peer's sync message
  first** (the responder-first order), resync burns it forward past everything the peer has used,
  in the encryption and the authentication pools, and later traffic uses fresh bytes
  (`restoring_one_party_is_healed_when_the_restored_side_verifies_the_peer_first`).
  **But the restored party's first handshake attempt, made before it knew, already used the same
  authentication key and pad as the first handshake** (the hello's authentication offset is
  identical, pinned in that test). An observer who recorded both hello tags can solve for that
  key and then forge a message for that one slot. By the structure of the MAC (a fresh pad per
  slot) later slots are expected to be unaffected, but that is reasoning, not a tested result. An
  earlier version of this register said "healed without reuse"; that was true of the encryption
  pad (which the test then checked) and not of the authentication pool.
* **A restored side that sends its sync message first** is refused by the peer as stale and
  reuses authentication material the same way
  (`a_restored_side_that_speaks_first_is_refused_as_stale_and_reuses_authentication_material`).
  Nothing local tells a party it was restored, so it cannot know which order to use: the
  start-up rule (an unsynced endpoint may not handshake) makes it ask first at every start, but
  answering while unsynced is allowed and this is the case that is refused as stale, not prevented.
  This depends on the peer being honest and not itself restored.
* **A stale genuine message used to defeat the "ask first" order; a nonce now closes that.** The
  TLA+ model (`formal-model.md`) found that a restored party accepted a **genuine but old** sync
  message from its peer, which burned nothing past what it had already used. A sync response now
  carries the nonce of the request it answers, and a request does not survive a restart, so an old
  response is refused (`SyncNotRequested`;
  `a_stale_genuine_response_is_refused_by_a_restored_side_which_then_heals_properly`). **Still
  open:** a message of the restored party's that was lost or in flight when it was restored is
  reused and no exchange can tell it (needs durable local state); the "ask first" rule is now **enforced at the handshake**: an endpoint just opened refuses `Initiator::start` and `Responder::accept` (`NotSynced`) until it has applied a fresh response to its own request, so a restored party cannot make a hello from reused material before it has been burned forward. Answering is allowed while unsynced (the model shows a rule that lets nobody answer deadlocks, and that answering reuses at most an authentication slot the in-step peer has already spent; `formal-model.md`). The flag is in memory, the code was tested rather than re-modelled, and an endpoint kept alive across a disk rollback keeps it if its pools are unwitnessed (a witnessed pool notices the rollback and the gate closes, `design-catch-up.md`); nonce uniqueness is assumed.
* **Both parties restored to the same moment: not detected.** Their cursors agree, the
  handshake succeeds, and the same plaintext meets the same pad, giving the same ciphertext
  (`restoring_both_parties_is_not_detected_and_reuses_the_pad`). With two different plaintexts
  under that pad, the XOR of the ciphertexts is the XOR of the plaintexts.
* **Not covered:** a peer that is gone, or that lies about its cursor, or an attacker who
  restores one side and blocks the peer. Nothing local can distinguish a restore from the
  original state, which is why this stays Critical.

Operational rule until it is closed: **no backups of pool directories**, and treat any restore
or disk image rollback as a full compromise of the affected pools. A file witness does not change the
second part: a disk image rollback restores it as well.

A second way to repeat material was a crash in the middle of a replenishment followed by appending
the same material again. A replenishment now commits its batch whole or not at all, and a batch is
named by the offset at which it starts, so repeating the call adds it once
(`design-replenish.md`; crash injection at every step, tested). This rests on the platform's sync,
has not been tested against power loss and has had no outside review, and it does not change the
status of this issue.

## 2. Synchronisation between peers

Partially mitigated, not resolved. Built: the handshake checks pool cursors before consuming
anything, refusing a peer that is behind (`OutOfStep`) and, on witnessed pools, following one that is
ahead; `resync` burns both sides forward to the larger cursor (it cannot move
backwards), bounded by pool size and a caller policy. A hello, finished message or record that does
not verify spends nothing on the receiver, so a forged message no longer moves it past its peer
(`cybermesh-transport`, `session/verify_first_tests.rs`). A receiver follows a hello that is ahead
of it, once the hello has verified and within bounds given when the endpoint is built, so the next
handshake heals a lost message; a handshake that gets no answer can be given up without losing the
endpoint (`design-catch-up.md`, `session/catch_up_tests.rs`), and a handshake step that fails hands the
endpoint back unsynced (`HandshakeError`), so the next attempt needs a fresh sync and nothing is
reopened (`session/refusal_tests.rs`). This needs all four pools witnessed: an
unwitnessed receiver rolled back under a live endpoint would follow and reuse its own send material,
so unwitnessed endpoints follow nothing (and the transport no longer builds them). Divergence, replay,
reordering, partitions, interrupted resyncs and catch-ups, and repeated crashes during a sync are
exercised together, with restores, in `evidence-pad-consumption.md`: no reuse was found, and every
disagreement ends in a forward burn or a refusal. Not built or open:

* **The sync response is authenticated and fresh.** It carries a one-time MAC made from 32 fresh
  bytes the responder spends from its send authentication pool, covering the nonce of the request it
  answers; the requester reads the same bytes at the offset the message names **without consuming
  them**, verifies before changing anything, and only then burns. Forged, tampered, reflected and replayed messages burn nothing
  (`forged_and_tampered_messages_burn_nothing`,
  `a_message_that_was_already_applied_is_stale_and_changes_nothing`); a forger succeeds with
  probability at most `(blocks + 1) / 2^128` per message. A genuine message further ahead than the
  caller's `max_burn` is refused until the policy is raised.
* **The authentication material of a restored party is reused** by its own first message (see
  #1): authenticated resync does not fix that, it only stops a forger from exploiting resync.
* **Resync is manual and needs a quiescent pair.** It is needed at every start and when a peer is
  further ahead than the catch-up bounds; there is no detection of when to run it, and the order of
  the two messages matters after a restore.
* **No multiplexing within a set of pools.** Concurrent sessions run on separate **lanes**, each a
  set of four pools, and an endpoint claims its pools so that a second endpoint over any of them
  fails before anything is spent (`design-lanes.md`). Material cannot move between lanes, one lane
  carries one session at a time, and an ordering-aware allocation of one pool across sessions is not
  designed. A claim stops a second endpoint, not a second plain `Pool` handle.
* **No agreement on what was lost.** A crash that loses sent-but-undelivered records is healed
  by burning, so material is spent without carrying data.
* A peer that is wrong or malicious about its cursor is not distinguished from one that merely
  crashed. The catch-up budget bounds what it can make the other side burn between resyncs; failed
  checks are not counted.

## 3. The handshake

The protocol (hello, hello, finished, with the MAC covering both hellos) has unit,
mutation and property tests, and its limits are written down. A bounded TLA+ model covers pool
cursors and resynchronisation only (`formal-model.md`). The handshake has the statement, proofs and
models described below, each of a part of the protocol or in a symbolic setting, but **no checked
composable security proof of the whole protocol and no independent review**. Until it has both,
"information-theoretically secure handshake" is a design intention, not a result.

A written statement with a proof sketch exists (`security-statement.md`). It rests one session's
authentication on Portmann's composable theorem for Wegman-Carter tags under one hash key (read in
full text), and confidentiality on the one-time pad. That theorem lets each pad meet one check
within one session. The statement therefore bounds all checks of a lane at once (a receiver can
check against pads the sender spends later in another session), including several checks against one
unspent pad and checks against a slot the sender used for something else. That bound is
machine-checked in Lean for a model of the checks of one direction (`proofs-lean.md`); combining the
two directions, and whether the model matches the protocol, are arguments. Ending and abandoning,
the one-time pad over a channel that can be cut, the agreement the handshake gives, and the encoding
of tagged messages are arguments written for this repository (its section 6). Nothing here has been
reviewed. The pools refuse all-zero 8-byte words, the marker of erased material, so the material
used is not exactly uniform: the bound gains about `2^-51` per largest record, which dominates it
and is a real, small leak. A symbolic Tamarin model checks the protocol logic: agreement on the
handshake, records accepted in order and once, and no position used twice or in two roles, with
perfect tags and no restore (`proofs-tamarin.md`); it finds one of the two known restore attacks of
issue #1. It has had one review during development and none outside the project. Kani harnesses
check, within bounds, that the encoders are injective, that the domain strings separate the message
types, and that the offset arithmetic of `check_offsets` and `burn_to` cannot overflow (`proofs-kani.md`). None of this changes the status of this issue. A gap found earlier, in which a
receiver could be made to read the sender's pads as keys, is addressed by fixed authentication slots
(`design-auth-slots.md`); the argument for them has had no outside review either.

## 4 to 8

* **4. Provenance.** A pool created with `ProvisionedShared` is only as good as the operator's
  claim about how the bytes were made and delivered. The crate refuses `Pseudorandom` and
  `Public` declarations; it cannot tell a good source from a bad one.
* **5. Erasure.** `Pool` overwrites what it issues and what it burns, and syncs. A reservation
  refused as `Burned` (its region already holds an erased word) leaves that region as it is: material
  that was never issued, below the cursor. Journaling file systems,
  snapshots, flash wear levelling and backups can keep old copies. Pools are not encrypted at
  rest.
* **6. Identity.** Approvals and shares are authenticated with pairwise MACs; there is no group
  identity, no public key infrastructure (by design: it would be computational), and the
  registry is in-memory, without persistence, rollback protection or agreement across
  verifiers.
* **7. Side channels.** Field multiplication and tag comparison avoid secret-dependent
  branches and table lookups. Reed-Solomon elimination, Lagrange interpolation, share
  validation and the pool's file I/O are not constant time, and nothing has been reviewed or
  measured.
* **8. Public verifiability.** Every tag is symmetric: the holder of the key can both make and
  check it, so tags convince only their verifier and give no non-repudiation. Governance and
  identity signatures elsewhere in CyberMesh stay Ed25519 and are computational.

## Literature behind the register

`literature-review.md` records what the sources say. For #1 the known direction is a protected
monotonic counter or a quorum of witnesses (ROTE, Ariadne and Memoir address rollback for trusted
execution; none applies to a pool of plain files without protected hardware). For #4, NIST SP
800-90B says its estimation methods rest on statistical assumptions and "should not replace
in-depth analysis" of the noise source. For #5, Wei et al. found that overwriting the whole visible
address space twice is usually, not always, sufficient on SSDs and that file-level techniques
designed for hard drives are not effective; Gutmann 1996 covers magnetic media and volatile memory,
**not flash**, and NIST SP 800-88 Rev. 1 was withdrawn on 2025-09-26 in favour of Rev. 2. For #8,
Swanson and Stinson. For #7, Kocher 1996 and Bernstein 2005.

## What this register does not cover

This is the list the review raised. The limits of each crate are in `limitations.md`,
`authentication.md`, `transport-protocol.md`, `trust-policy.md`, `secure-routing.md` and
`private-computation.md`. A first verified literature review is in `literature-review.md` (74 records; read its section 1 for what
the verification levels do and do not show). A bounded TLA+ model of pool cursors and resynchronisation exists (`formal-model.md`), and a symbolic Tamarin model of the handshake (`proofs-tamarin.md`); no paper has been written, and no
benchmarks of the real protocol code exist yet (`simulation.md` covers the routing and budget model only).
