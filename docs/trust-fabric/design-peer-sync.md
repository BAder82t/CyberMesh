# Design: agreement on pool offsets between peers (known issue #2)

Status: **proposed, not implemented.** Sections 2 and 3 are checked in the bounded TLA+ model
(`formal-model.md`); the burn budget and lanes are not modelled. Experimental, unaudited. Nothing
here changes the status of known issue #2.

## 1. The gap this addresses

`known-issues.md` #2 asks for authenticated, multiplexed agreement on pool offsets, with a defined
recovery when parties disagree. Authenticated and fresh resynchronisation exists
(`transport-protocol.md`). What is missing:

1. **Recovery is manual.** Any lost message leaves the pair `OutOfStep` until the application runs a
   request and a response.
2. **A receiver spends material before it knows a message is genuine.** `Responder::accept`,
   `Initiator::finish`, `Responder::finish` and `Session::open` reserve the authentication pad (and
   for a hello, the hash key) and then verify. A forged message therefore moves the receiver's cursor
   **past the sender's**, and the pair stays out of step until a resync moves the sender forward.
3. **Nothing stops two users of one pool set.** Each reservation is locked, so no byte is issued
   twice by one directory, but two endpoints over the same pools interleave their reservations and
   desynchronise the pair. Concurrent sessions are not designed.
4. **No defined behaviour for a peer that is wrong about its cursor**, beyond a per-call `max_burn`.

## 2. Verify before consuming

Every receive path reads its key material with `Pool::peek_unspent`, verifies, and only then
reserves it. `resync` already works this way.

This gives an invariant that does not hold today: **between honest parties, with no restore, a
receiver's cursor is never ahead of the sender's cursor for the same pool.** A forged message
changes nothing on the receiver. A session still ends at the first failure.

Cost to the security statement: the same unspent key and pad can now face more than one forgery
attempt (a forged hello can be sent repeatedly). Accept or reject is the only answer, so the bound
becomes the number of attempts times `(blocks + 1) / 2^128`. The statement in `authentication.md`
has to say so, and the bound has to be checked against the construction before this is built. The
number of failed attempts at one offset should be counted and capped.

## 3. Catching up from the hello

With that invariant, every loss leaves the **sender** ahead, and the sender's hello already names its
offsets. So the receiver can follow without a separate exchange:

```text
on a hello with offsets (a, e), for the receive pools with cursors (ra, re):
  if a < ra or e < re:            refuse (stale, replayed, or the sender is behind)
  if a - ra or e - re > max_burn: refuse (policy)
  peek key and pad at a, verify the hello                // nothing changed yet
  burn the receive pools forward to (a, e), then consume as today
```

* No message format changes: the offsets are already inside authenticated bytes.
* A replayed hello that was never delivered can make the receiver burn forward once, onto material
  the sender has already spent. It cannot open a session without the finished message, which covers
  the responder's fresh hello. The replay costs the responder the bytes of one hello.
* The gap rules of `resync` apply (a gap under 8 bytes cannot arise, except at the end of a pool).
* The start-up rule is unchanged: an unsynced endpoint neither starts nor accepts a handshake, so a
  restored party still has to ask first.
* Records stay strictly in order inside a session. A lost record ends the session; the next
  handshake heals it.

`resync` remains for the cases a hello cannot cover: the start of every process, and a party that is
**behind** on its own send pools (a restore).

## 4. When the parties disagree

| What a party sees | Possible causes | Action |
|---|---|---|
| Peer's send offset ahead, within `max_burn`, authentic | lost or in-flight messages, a crash, forged sync requests | catch up, continue |
| Ahead, over `max_burn`, authentic | long outage, a lease larger than the policy, a faulty peer | refuse, report; an operator raises the limit or replaces the pools |
| Behind | replay, or the peer was restored | refuse, change nothing; a genuine restored peer heals through its own `resync` |
| Does not verify | forgery, different material, corruption | refuse, change nothing, count it |
| Repeated failures or catch-ups past a budget | attack, or a faulty peer | stop using the pool set and report |

A peer holds the shared material and can always waste it. A **burn budget** per pool set, on top of
the per-step `max_burn`, limits how much a faulty one can waste before a person looks. An
`OutOfStep` report is unauthenticated, so nothing that spends material may be triggered by it without
such a limit.

## 5. Concurrent sessions: separate lanes

Allocation of one pool between concurrent sessions needs both sides to agree on an order, and records
read at arbitrary offsets, which forward-only erasure forbids. The proposal avoids it:

* a **lane** is a complete set of four pools; `n` concurrent sessions need `n` provisioned lanes;
* an `Endpoint` takes an **exclusive claim** on its pools for as long as it lives, so a second user
  of a lane fails at open instead of desynchronising it;
* which lane a connection uses is public and chosen by the application; choosing a wrong or busy lane
  fails before anything is spent.

The price is that material cannot move between lanes: one can run out while another is unused.

## 6. What this would not close

* A restored party (#1), beyond what the start-up rule and a restore witness already do.
* Material lost with a message is still burned: it carried no data.
* Availability: an attacker who can drop or alter traffic can still stop it.
* Delivery acknowledgement: neither side learns what the other actually received.
* The handshake itself has no proof or model (#3).

## 7. Order of work

1. Done: the TLA+ model covers verify-before-consume, catch-up from the hello, a bad-tag adversary
   and message loss, and checks the invariant of section 2 and reuse (`formal-model.md`).
2. Verify before consuming, with the corrected security statement.
3. Catch-up from the hello, with the burn budget.
4. Exclusive claims and lanes.

## 8. Design choices

| Choice | Taken |
|---|---|
| Catch-up on by default | yes, bounded by `max_burn` given when the endpoint is built |
| Catch-up inside a session (skip lost records) | no: strict order stays |
| Concurrency | static lanes |
| Budget | per pool set, kept in memory; a restart goes through the start-up rule anyway |
