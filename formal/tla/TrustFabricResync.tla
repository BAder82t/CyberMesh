---------------------------- MODULE TrustFabricResync ----------------------------
(***************************************************************************)
(* Abstract model of pool use, records, handshake-style messages and the   *)
(* authenticated resynchronisation message of cybermesh-transport.         *)
(*                                                                         *)
(* This is a model of the PROTOCOL as documented in                        *)
(* docs/trust-fabric/transport-protocol.md, not of the Rust code, and it   *)
(* is checked by TLC over a small bounded state space. A pass is not a     *)
(* proof; a counterexample is a concrete trace worth testing in the code.  *)
(*                                                                         *)
(* One "slot" stands for one use of pool material: 32 authentication bytes *)
(* (hash key and pad) or one encryption pad. Cursors count slots.          *)
(*                                                                         *)
(* The MAC is ideal: a tag verifies only if an honest party made it for    *)
(* exactly that message, EXCEPT that the adversary can forge for any slot  *)
(* whose key and pad were used for two different messages (a reused slot). *)
(* That is the weakest form of the one-time-MAC reuse failure, and it is   *)
(* an assumption of the model, not something it derives.                   *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxC,        \* pool size in slots
    MaxSends,    \* bound on total honest messages sent
    AuthSync,    \* TRUE: sync message carries a one-time MAC (PR #65); FALSE: it does not
    Fresh,       \* TRUE: a sync is accepted only as the answer to a fresh nonce the receiver chose
    MaxNonce,    \* bound on nonces issued
    Restore,     \* TRUE: a party's state may be rolled back to an earlier backup
    NoLoss,      \* TRUE: messages are never lost (they may still be replayed or delayed)
    InStepOnly,  \* TRUE: a restore happens only when the peer has seen everything the party sent
                 \* (no message of the party's is lost or in flight): the quiescent case
    Startup,     \* TRUE: every party starts quarantined (the rule needs no oracle), not only a restored one
    Answerers,   \* parties that may answer a sync request while quarantined
    Discipline,  \* TRUE: a restored party sends nothing until it has applied a peer sync
                 \* (assumes an oracle that tells it it was restored; the real code has none)
    GateRecv,    \* TRUE (with Discipline): a quarantined party also refuses to accept a hello or a
                 \* record, as Responder::accept does in cybermesh-transport (the gate of PR #73)
    Witness,     \* TRUE: each party has a restore witness (docs/trust-fabric/design-restore-witness.md):
                 \* a per-pool floor kept outside the restored files, raised before a cursor advances,
                 \* and a restore burns the cursors forward to it. Modelled as an atomic step.
    Lease,       \* the witness is raised in multiples of Lease slots (1 = exact); a larger lease burns more
    MaxRestores, \* number of restore actions allowed (1 = one party; 2 = both parties can be restored)
    VerifyFirst, \* TRUE: a receiver spends material only after a message verifies
                 \* (docs/trust-fabric/design-peer-sync.md). FALSE: as the code does today
    Junk,        \* TRUE: the adversary delivers messages with the right offsets and a bad tag
    CatchUp,     \* TRUE: a synced receiver follows an authentic hello that is ahead of it
    RestartOnRestore, \* TRUE: a restore is a restart of the process, so the party is unsynced again
                 \* and forgets its pending nonce. FALSE: the endpoint stays in memory while its disk is
                 \* rolled back, so it keeps its synced flag and its pending nonce
    WitnessRollback, \* TRUE (with Witness): a restore also rolls the witness back to its floor at the
                 \* time of the backup, as a whole-disk or virtual-machine rollback does to a file witness.
                 \* Outside the design's assumption: the reuse is expected to be found
    WitnessFaults \* TRUE (with Witness): a witness may fail (missing, corrupt, unreadable, held by another
                 \* handle), and the party then stops for good, as Pool::open refuses; the witness may be
                 \* rolled back on its own to its floor at the last backup (the pool refuses to open if a
                 \* cursor is past it, and burns forward to it otherwise); and a crash may fall between
                 \* the witness write and the cursor write (the floor rises, the cursor does not)

Parties == {"A", "B"}
Peer(p) == IF p = "A" THEN "B" ELSE "A"
Max(x, y) == IF x >= y THEN x ELSE y
Min(x, y) == IF x <= y THEN x ELSE y

VARIABLES
    cur,        \* cur[p] = [sa, se, ra, re]: p's send-auth, send-enc, and its copies of the
                \* peer's send-auth and send-enc cursors
    backup,     \* backup[p] = an earlier value of cur[p]
    net,        \* honest messages ever sent and not lost (delivery does not remove: replay is free)
    uses,       \* {<<sender, auth offset, message id>>}
    encUses,    \* {<<sender, enc offset, message id>>}
    sends,      \* honest messages sent so far
    restores,   \* number of restore actions taken
    quarantine, \* quarantine[p]: p was restored and has not yet applied a peer sync
    lost,       \* a message was lost
    synced,     \* a sync message was applied
    forgedOk,   \* the adversary got a forged message accepted
    wfloor,     \* wfloor[p] = [sa, se, ra, re]: p's witness floor, at least cur[p] in every field
    pending,    \* pending[p]: the nonce p is waiting for a sync to answer (0 = none)
    nonces,     \* nonces issued so far (a nonce is never reused, even after a restore)
    skipped,    \* a receiver has caught up from a hello that was ahead of it
    wbackup,    \* wbackup[p] = p's witness floor when backup[p] was taken
    stopped     \* stopped[p]: p's witness failed or is behind its pool, so p refuses to open its pools

vars == <<cur, backup, net, uses, encUses, sends, restores, quarantine, lost, synced, forgedOk, wfloor, pending, nonces, skipped, wbackup, stopped>>

Zero == [sa |-> 0, se |-> 0, ra |-> 0, re |-> 0]

\* The witness floor after p's cursors become c: a field that rises past its floor raises the floor to
\* the next multiple of Lease (capped at the pool size). Unchanged when there is no witness.
Rise(x, f) == IF x > f THEN Min(MaxC, ((x + Lease - 1) \div Lease) * Lease) ELSE f
Raise(p, c) ==
    IF Witness
    THEN [wfloor EXCEPT ![p] = [sa |-> Rise(c.sa, wfloor[p].sa), se |-> Rise(c.se, wfloor[p].se),
                                ra |-> Rise(c.ra, wfloor[p].ra), re |-> Rise(c.re, wfloor[p].re)]]
    ELSE wfloor

Init ==
    /\ cur = [p \in Parties |-> Zero]
    /\ backup = [p \in Parties |-> Zero]
    /\ net = {}
    /\ uses = {}
    /\ encUses = {}
    /\ sends = 0
    /\ restores = 0
    /\ quarantine = [p \in Parties |-> Startup]
    /\ lost = FALSE
    /\ synced = FALSE
    /\ forgedOk = FALSE
    /\ wfloor = [p \in Parties |-> Zero]
    /\ pending = [p \in Parties |-> 0]
    /\ nonces = 0
    /\ skipped = FALSE
    /\ wbackup = [p \in Parties |-> Zero]
    /\ stopped = [p \in Parties |-> FALSE]

CanSpeak(p) == ~(Discipline /\ quarantine[p])

(* --- honest sending ------------------------------------------------------ *)

SendRecord(p) ==
    /\ ~stopped[p] /\ CanSpeak(p) /\ sends < MaxSends
    /\ cur[p].sa < MaxC /\ cur[p].se < MaxC
    /\ LET c == cur[p]
           m == [kind |-> "rec", from |-> p, off |-> c.sa, eoff |-> c.se, id |-> sends + 1]
       IN /\ cur' = [cur EXCEPT ![p].sa = c.sa + 1, ![p].se = c.se + 1]
          /\ wfloor' = Raise(p, cur'[p])
          /\ net' = net \cup {m}
          /\ uses' = uses \cup {<<p, c.sa, sends + 1>>}
          /\ encUses' = encUses \cup {<<p, c.se, sends + 1>>}
          /\ sends' = sends + 1
    /\ UNCHANGED <<backup, restores, quarantine, lost, synced, forgedOk, pending, nonces, skipped, wbackup, stopped>>

\* A hello (or finished) message: spends authentication material, not encryption material.
\* The sender spends BEFORE it knows whether the peer's cursors agree.
SendHello(p) ==
    /\ ~stopped[p] /\ CanSpeak(p) /\ sends < MaxSends
    /\ cur[p].sa < MaxC
    /\ LET c == cur[p]
           m == [kind |-> "hello", from |-> p, off |-> c.sa, eoff |-> c.se, id |-> sends + 1]
       IN /\ cur' = [cur EXCEPT ![p].sa = c.sa + 1]
          /\ wfloor' = Raise(p, cur'[p])
          /\ net' = net \cup {m}
          /\ uses' = uses \cup {<<p, c.sa, sends + 1>>}
          /\ sends' = sends + 1
    /\ UNCHANGED <<backup, encUses, restores, quarantine, lost, synced, forgedOk, pending, nonces, skipped, wbackup, stopped>>

\* The sync message: spends one authentication slot, reports its cursors AFTER spending.
\* Under Fresh the message answers a nonce the peer issued (n is public: the adversary can relay it);
\* otherwise it is unsolicited (nonce 0) as in the shipped protocol.
SendSync(p, n) ==
    /\ ~stopped[p] /\ (CanSpeak(p) \/ p \in Answerers) /\ sends < MaxSends
    /\ cur[p].sa < MaxC
    /\ IF Fresh THEN n \in 1..nonces ELSE n = 0
    /\ LET c == cur[p]
           m == [kind |-> "sync", from |-> p, off |-> c.sa, csa |-> c.sa + 1, cse |-> c.se,
                 cra |-> c.ra, cre |-> c.re, nonce |-> n, id |-> sends + 1]
       IN /\ cur' = [cur EXCEPT ![p].sa = c.sa + 1]
          /\ wfloor' = Raise(p, cur'[p])
          /\ net' = net \cup {m}
          /\ uses' = uses \cup {<<p, c.sa, sends + 1>>}
          /\ sends' = sends + 1
    /\ UNCHANGED <<backup, encUses, restores, quarantine, lost, synced, forgedOk, pending, nonces, skipped, wbackup, stopped>>

(* --- delivery ------------------------------------------------------------ *)

\* Receiver q accepts a record or hello if the offsets agree with its copies. With CatchUp it also
\* accepts a hello that is ahead (never behind), unless quarantined, and moves its copies up to it.
\* A record also spends encryption material at the receiver.
Ahead(q, m) ==
    /\ CatchUp /\ m.kind = "hello" /\ ~quarantine[q]
    /\ m.off >= cur[q].ra /\ m.eoff >= cur[q].re

RecvData(q, m) ==
    /\ ~stopped[q] /\ m \in net /\ m.from = Peer(q) /\ m.kind \in {"rec", "hello"}
    /\ (m.off = cur[q].ra /\ m.eoff = cur[q].re) \/ Ahead(q, m)
    /\ ~(GateRecv /\ Discipline /\ quarantine[q])
    /\ cur' = [cur EXCEPT ![q].ra = m.off + 1,
                          ![q].re = IF m.kind = "rec" THEN m.eoff + 1 ELSE m.eoff]
    /\ wfloor' = Raise(q, cur'[q])
    /\ skipped' = (skipped \/ m.off > cur[q].ra \/ m.eoff > cur[q].re)
    /\ UNCHANGED <<backup, net, uses, encUses, sends, restores, quarantine, lost, synced, forgedOk, pending, nonces, wbackup, stopped>>

\* A message with a bad tag reaches q. A receiver that spends the authentication slot before
\* verifying moves its copy forward; one that verifies first changes nothing (so no step).
BadMessage(q) ==
    /\ ~stopped[q] /\ Junk /\ ~VerifyFirst /\ cur[q].ra < MaxC
    /\ ~(GateRecv /\ Discipline /\ quarantine[q])
    /\ cur' = [cur EXCEPT ![q].ra = cur[q].ra + 1]
    /\ wfloor' = Raise(q, cur'[q])
    /\ UNCHANGED <<backup, net, uses, encUses, sends, restores, quarantine, lost, synced, forgedOk, pending, nonces, skipped, wbackup, stopped>>

\* Burn forward to the larger cursor in all four directions of pool use.
Burn(q, csa, cse, cra, cre) ==
    [cur[q] EXCEPT !.ra = Max(cur[q].ra, csa), !.re = Max(cur[q].re, cse),
                   !.sa = Max(cur[q].sa, cra), !.se = Max(cur[q].se, cre)]

\* A genuine sync is refused as stale if its slot is below the receiver's copy (already spent).
RecvSync(q, m) ==
    /\ ~stopped[q] /\ m \in net /\ m.from = Peer(q) /\ m.kind = "sync"
    /\ m.off >= cur[q].ra
    /\ (Fresh => (pending[q] # 0 /\ m.nonce = pending[q]))
    /\ cur' = [cur EXCEPT ![q] = Burn(q, m.csa, m.cse, m.cra, m.cre)]
    /\ wfloor' = Raise(q, cur'[q])
    /\ synced' = TRUE
    /\ quarantine' = [quarantine EXCEPT ![q] = FALSE]
    /\ pending' = [pending EXCEPT ![q] = 0]
    /\ UNCHANGED <<backup, net, uses, encUses, sends, restores, lost, forgedOk, nonces, skipped, wbackup, stopped>>

Reused(d, o) ==
    \E u1 \in uses : \E u2 \in uses :
        u1[1] = d /\ u1[2] = o /\ u2[1] = d /\ u2[2] = o /\ u1[3] # u2[3]

\* The adversary builds a sync message of its own choosing and delivers it. It is accepted only if
\* the sync carries no MAC (AuthSync = FALSE) or the adversary knows the slot's key and pad.
ForgedSync(q) ==
    /\ ~stopped[q]
    /\ \E off \in 0..MaxC : \E csa \in 0..MaxC : \E cse \in 0..MaxC :
       \E cra \in 0..MaxC : \E cre \in 0..MaxC :
         /\ off >= cur[q].ra
         /\ (~AuthSync \/ Reused(Peer(q), off))
         /\ cur' = [cur EXCEPT ![q] = Burn(q, csa, cse, cra, cre)]
         /\ cur'[q] # cur[q]
         /\ wfloor' = Raise(q, cur'[q])
    /\ forgedOk' = TRUE
    /\ UNCHANGED <<backup, net, uses, encUses, sends, restores, quarantine, lost, synced, pending, nonces, skipped, wbackup, stopped>>

\* A party chooses a nonce no earlier request used. Choosing one spends no pool material.
Request(p) ==
    /\ ~stopped[p] /\ Fresh /\ nonces < MaxNonce
    /\ nonces' = nonces + 1
    /\ pending' = [pending EXCEPT ![p] = nonces + 1]
    /\ UNCHANGED <<cur, backup, net, uses, encUses, sends, restores, quarantine, lost, synced, forgedOk, wfloor, skipped, wbackup, stopped>>

Lose(m) ==
    /\ ~NoLoss /\ m \in net
    /\ net' = net \ {m}
    /\ lost' = TRUE
    /\ UNCHANGED <<cur, backup, uses, encUses, sends, restores, quarantine, synced, forgedOk, wfloor, pending, nonces, skipped, wbackup, stopped>>

(* --- backup and restore -------------------------------------------------- *)

TakeBackup(p) ==
    /\ Restore /\ backup[p] # cur[p]
    /\ backup' = [backup EXCEPT ![p] = cur[p]]
    /\ wbackup' = [wbackup EXCEPT ![p] = wfloor[p]]
    /\ UNCHANGED <<cur, net, uses, encUses, sends, restores, quarantine, lost, synced, forgedOk, wfloor, pending, nonces, skipped, stopped>>

RestoreOne(p) ==
    /\ ~stopped[p] /\ Restore /\ restores < MaxRestores /\ backup[p] # cur[p]
    /\ (InStepOnly => (cur[p].sa = cur[Peer(p)].ra /\ cur[p].se = cur[Peer(p)].re))
    \* With a witness, the restored party burns every cursor forward to its floor (nothing it spent
    \* is offered again); the floor itself is not rolled back. Without one, the cursors go back.
    \* With WitnessRollback the witness goes back too, to its floor at the time of the backup.
    /\ LET f == IF WitnessRollback THEN wbackup[p] ELSE wfloor[p]
       IN /\ cur' = [cur EXCEPT ![p] = IF Witness
                                       THEN [sa |-> Max(backup[p].sa, f.sa), se |-> Max(backup[p].se, f.se),
                                             ra |-> Max(backup[p].ra, f.ra), re |-> Max(backup[p].re, f.re)]
                                       ELSE backup[p]]
          /\ wfloor' = IF Witness /\ WitnessRollback THEN [wfloor EXCEPT ![p] = f] ELSE wfloor
    /\ quarantine' = IF RestartOnRestore THEN [quarantine EXCEPT ![p] = TRUE] ELSE quarantine
    \* a restart is a new process: a nonce it was waiting for is forgotten (not so if only the disk
    \* was rolled back)
    /\ pending' = IF RestartOnRestore THEN [pending EXCEPT ![p] = 0] ELSE pending
    /\ restores' = restores + 1
    /\ UNCHANGED <<backup, net, uses, encUses, sends, lost, synced, forgedOk, nonces, skipped, wbackup, stopped>>

(* --- witness faults (WitnessFaults) ---------------------------------------- *)

\* The witness is missing, corrupt, unreadable or held by another handle: Pool::open refuses, so the
\* party stops for good. Nothing it holds is spent again.
WitnessFail(p) ==
    /\ WitnessFaults /\ Witness /\ ~stopped[p]
    /\ stopped' = [stopped EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<cur, backup, net, uses, encUses, sends, restores, quarantine, lost, synced, forgedOk, wfloor, pending, nonces, skipped, wbackup>>

\* The witness alone is rolled back to its floor at the last backup, and the party restarts. If a
\* cursor is past that floor the pool refuses to open (the party stops); otherwise it burns forward to
\* the old floor. A floor rises only when a cursor passes it, so a floor that differs from the one at
\* the backup was raised by a cursor now past the old one: in this model the second branch is not
\* reached and the action is a refusal (counted as a restart against MaxRestores).
Below(c, f) == c.sa <= f.sa /\ c.se <= f.se /\ c.ra <= f.ra /\ c.re <= f.re
WitnessBehind(p) ==
    /\ WitnessFaults /\ Witness /\ ~stopped[p] /\ wbackup[p] # wfloor[p]
    /\ restores < MaxRestores
    /\ IF Below(cur[p], wbackup[p])
       THEN /\ wfloor' = [wfloor EXCEPT ![p] = wbackup[p]]
            /\ cur' = [cur EXCEPT ![p] = wbackup[p]]
            /\ stopped' = stopped
       ELSE /\ stopped' = [stopped EXCEPT ![p] = TRUE]
            /\ UNCHANGED <<cur, wfloor>>
    /\ restores' = restores + 1
    /\ quarantine' = IF RestartOnRestore THEN [quarantine EXCEPT ![p] = TRUE] ELSE quarantine
    /\ pending' = IF RestartOnRestore THEN [pending EXCEPT ![p] = 0] ELSE pending
    /\ UNCHANGED <<backup, net, uses, encUses, sends, lost, synced, forgedOk, nonces, skipped, wbackup>>

\* A crash between the witness write and the cursor write of a send reservation, then a restart: the
\* floor has risen and the cursor has not, and opening burns every cursor forward to its floor.
RaiseOnly(p) ==
    /\ WitnessFaults /\ Witness /\ ~stopped[p] /\ restores < MaxRestores
    /\ \E fld \in {"sa", "se"} :
         /\ cur[p][fld] < MaxC
         /\ LET wf == [wfloor[p] EXCEPT ![fld] = Rise(cur[p][fld] + 1, wfloor[p][fld])]
            IN /\ wfloor' = [wfloor EXCEPT ![p] = wf]
               /\ cur' = [cur EXCEPT ![p] = wf]
    /\ quarantine' = IF RestartOnRestore THEN [quarantine EXCEPT ![p] = TRUE] ELSE quarantine
    /\ pending' = IF RestartOnRestore THEN [pending EXCEPT ![p] = 0] ELSE pending
    /\ restores' = restores + 1
    /\ UNCHANGED <<backup, net, uses, encUses, sends, lost, synced, forgedOk, nonces, skipped, wbackup, stopped>>

Next ==
    \/ \E p \in Parties : SendRecord(p) \/ SendHello(p) \/ (\E n \in 0..MaxNonce : SendSync(p, n)) \/ Request(p)
    \/ \E p \in Parties : WitnessFail(p) \/ WitnessBehind(p) \/ RaiseOnly(p)
    \/ \E q \in Parties : \E m \in net : RecvData(q, m) \/ RecvSync(q, m)
    \/ \E q \in Parties : ForgedSync(q) \/ BadMessage(q)
    \/ \E m \in net : Lose(m)
    \/ \E p \in Parties : TakeBackup(p) \/ RestoreOne(p)

Spec == Init /\ [][Next]_vars

(* --- properties ---------------------------------------------------------- *)

\* No authentication slot is used for two different messages.
NoAuthReuse == \A d \in Parties : \A o \in 0..MaxC : ~Reused(d, o)

\* No encryption pad is used for two different messages (a two-time pad).
NoPadReuse ==
    \A u1 \in encUses : \A u2 \in encUses :
        (u1[1] = u2[1] /\ u1[2] = u2[2]) => u1[3] = u2[3]

\* A forged message is never accepted.
NoForgery == ~forgedOk

\* Sanity check for the witness: its floor is never below a cursor (so a burn to the floor never
\* moves a cursor backwards).
FloorBound ==
    Witness => \A p \in Parties :
        cur[p].sa <= wfloor[p].sa /\ cur[p].se <= wfloor[p].se /\ cur[p].ra <= wfloor[p].ra /\ cur[p].re <= wfloor[p].re

\* A party's copy of its peer's cursor never runs ahead of the peer's own cursor:
\* nothing has been burned that the peer did not itself spend.
NoOverrun ==
    \A p \in Parties : cur[p].ra <= cur[Peer(p)].sa /\ cur[p].re <= cur[Peer(p)].se

InStep == \A p \in Parties : cur[p].sa = cur[Peer(p)].ra /\ cur[p].se = cur[Peer(p)].re

\* Reachability check (expected to be VIOLATED): after a loss, a hello alone brings the pair back
\* in step, with no sync applied.
NotCaughtUp == ~(lost /\ skipped /\ ~synced /\ InStep)

\* Reachability checks (expected to be VIOLATED, which shows the state can be reached):
\* the pair loses a message, applies a sync, and ends up back in step.
NotHealed == ~(lost /\ synced /\ InStep /\ sends > 0 /\ ~forgedOk)

\* Reachability check (expected to be VIOLATED): a restored party applies a fresh sync, which lifts
\* its quarantine, and messages go on afterwards.
\* With Startup, the pair can come out of its start-up quarantine (expected to be VIOLATED when it can,
\* and to HOLD when the parties deadlock): both parties have applied a fresh sync.
NeverSequenced == ~(synced /\ \A p \in Parties : ~quarantine[p])

NotRecovered == ~(restores = 1 /\ synced /\ \A p \in Parties : ~quarantine[p]) \/ sends < 3

=============================================================================
