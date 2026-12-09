#!/usr/bin/env python3
"""Generate formal/tamarin/Transport.spthy (the rules); lemmas are appended from lemmas.spthy."""
import sys

OUT = sys.argv[1]
LEMMAS = sys.argv[2]

H = r'''theory Transport
begin

/*
 * Symbolic model of the transport of crates/cybermesh-transport (session.rs, resync.rs), for
 * docs/trust-fabric/proofs-tamarin.md. Experimental, unaudited.
 *
 * A lane is two parties, the initiator 'I' and the responder 'R', and four pools. Each direction has
 * a secret seed, and a party is named by the seed of the direction it sends on. Slot n of the
 * authentication pool of direction d is a key half kh(d, n) and a pad half ph(d, n); the encryption
 * pool is cut into one segment per record, eh(d, n). Only the two parties know the seeds, and the
 * same position always gives the same material: a party that uses a position twice reuses it. The
 * lane id the code uses is public and appears in no message, so it is left out.
 *
 * Each party has exactly one state fact St(me, peer, role, sa, se, ra, re, mode) at a time: me and
 * peer are the seeds of its send and receive directions, sa and se its send authentication and
 * send encryption cursors, ra and re its copies of the peer's. The mode is one of
 *   <'ep', epoch, synced>                                         an Endpoint
 *   <'rs1', epoch, pse, pre, pra> ... <'rs3', ...>                 an Endpoint inside resync
 *   <'iw', epoch, sid, kI, hI>                                    an Initiator waiting for the hello
 *   <'rw', epoch, sid, kR, kI, hI, hR>                            a Responder waiting for finished
 *   <'ss', epoch, sid, kSend, kRecv, ss, rs, sc, rc, se0, re0>   a Session
 * where ss and rs are the next sequence numbers, sc and rc whether each direction has closed, and
 * se0 and re0 the encryption cursors the session started with (ghost fields, not in the code, used
 * only to state invariants). Every cursor only moves forward, syntactically (it stays, or gains a
 * term), so Tamarin treats the four cursor positions of St as monotonic.
 *
 * ITok(sid) and RTok(party, sid) are bookkeeping, not protocol state: made with a waiting state
 * and consumed with it, so they remove no behaviour; they let Tamarin see that a party finishes a
 * given session id at most once.
 *
 * Tags are symbolic: mac(k, p, m) can be made only by someone who knows k and p. Verification is an
 * exact match. Encryption is otp(m, e), decrypted with dec(c, e); a receiver decrypts with the pad at
 * its own cursor, so a cursor that does not match the sender's gives a frame that is not the one sent.
 *
 * Fields a party echoes from the network (the sync nonce, the session id, the peer's role) are
 * fixed-length atomic fields on the wire, so they are typed as names (~ fresh, $ public).
 *
 * Switches (tamarin-prover -D=NAME): RESTORE adds backup and restore of unwitnessed pools; MUT_*
 * are mutations of the protocol and TRIM_* remove rules a given existence lemma does not need, each
 * described where it acts. Reuse of a position is visible as a second use of it; no rule gives the
 * adversary what a reused key or pad would leak.
 */

heuristic: O "Transport.oracle"

builtins: natural-numbers

functions: kh/2 [private], ph/2 [private], eh/2 [private], mac/3, otp/2, dec/2
equations: dec(otp(m, e), e) = m

restriction peer:
  "All a b #i. IsPeer(a, b)@i ==> ((a = 'I' & b = 'R') | (a = 'R' & b = 'I'))"

/* ---------------------------------------------------------------- lanes */

// Provisioning: both parties hold identical copies of the four pools, all cursors at the start.
// The code opens an endpoint unsynced and requires one request and response before the first
// handshake. Here both start synced: that first exchange is one of the resyncs the model allows at
// any time, so every trace of the code is still a trace here. Without a restore nothing else
// depends on the flag.
rule NewLane:
  [ Fr(~dI), Fr(~dR), Fr(~epI), Fr(~epR) ]
  --[ Lane(~dI, ~dR) ]->
  [ St(~dI, ~dR, 'I', %1, %1, %1, %1, <'ep', ~epI, 'yes'>),
    St(~dR, ~dI, 'R', %1, %1, %1, %1, <'ep', ~epR, 'yes'>),
    !Epoch(~dI, 'I', ~epI), !Epoch(~dR, 'R', ~epR) ]

/* ---------------------------------------------------------------- resynchronisation */

// Endpoint::sync_request: a fresh public nonce, held by the caller. A request belongs to one
// opening of the endpoint (an epoch); resync accepts it only in that epoch, so a restart forgets it.
// It reads the epoch from a persistent fact instead of the party's state, which it does not change.
rule SyncRequest:
  [ !Epoch(~me, $r, ~ep), Fr(~nc) ]
  --[ SyncRequested(~me, ~nc) ]->
  [ Req(~me, ~ep, ~nc), Out(<'Q', $r, ~nc>) ]

// Endpoint::sync_response, allowed while unsynced: spend one slot as one-time material (both
// halves), report the four cursors after spending it.
rule SyncAnswer:
  let body = <'S', $r, ~nc, %se, %sa %+ %1, %re, %ra>
  in
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, syn>), In(<'Q', $q, ~nc>) ]
  --[ IsPeer($r, $q), UseAuth(~me, %sa, 'sync'), Answered(~me) ]->
  [ St(~me, ~peer, $r, %sa %+ %1, %se, %ra, %re, <'ep', ~ep, syn>),
    Out(<body, mac(kh(~me, %sa), ph(~me, %sa), <'sync', body>)>) ]

// Endpoint::resync: the response must echo the nonce of a request of this endpoint and name a slot
// not below this side's copy (not stale: at it, or ahead of it by a gap d); it is verified against
// that slot before anything changes. Then that slot is spent and every cursor burns forward to the
// larger of the two, one pool at a time (Burn_SE, Burn_SA, Burn_RE), as the code does after it has
// checked all four targets.
'''

def resync_rules():
    out = []
    out.append('''rule Resync:
  let body = <'S', $q, ~nc, %pse, %ra %+ %1, %pre, %pra>
  in
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, syn>), Req(~me, ~ep, ~nc),
    In(<body, mac(kh(~peer, %ra), ph(~peer, %ra), <'sync', body>)>) ]
  --[ IsPeer($r, $q), RecvUse(~peer, %ra, 'sync'), ResyncStarted(~me, ~nc) ]->
  [ St(~me, ~peer, $r, %sa, %se, %ra %+ %1, %re, <'rs1', ~ep, %pse, %pre, %pra>) ]

// A response whose slot is ahead of this side's copy: verified, then the copy burns forward to that
// slot, and Resync above spends it.
rule Resync_Follow:
  let body = <'S', $q, ~nc, %pse, %ra %+ %d %+ %1, %pre, %pra>
  in
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, syn>), Req(~me, ~ep, ~nc),
    In(<body, mac(kh(~peer, %ra %+ %d), ph(~peer, %ra %+ %d), <'sync', body>)>) ]
  --[ IsPeer($r, $q), Followed(~me) ]->
  [ St(~me, ~peer, $r, %sa, %se, %ra %+ %d, %re, <'ep', ~ep, syn>), Req(~me, ~ep, ~nc) ]
''')
    # Burn steps. Each moves one cursor to the larger of it and a target: equal, behind (keep), or
    # ahead (gain the gap). The pattern binds the cursor and the target so that the new cursor
    # syntactically contains the old one.
    steps = [
        ('SE', 'rs1', 'rs2', 'pre'),   # my send encryption  <- peer's copy of it
        ('SA', 'rs2', 'rs3', 'pra'),   # my send authentication <- peer's copy of it
        ('RE', 'rs3', 'ep', 'pse'),    # my copy of the peer's encryption <- peer's own
    ]
    for cur, m_in, m_out, tgt in steps:
        for case in ('Eq', 'Behind', 'Ahead'):
            c = {'SA': '%sa', 'SE': '%se', 'RE': '%re'}[cur]
            pend = {'pse': '%pse', 'pre': '%pre', 'pra': '%pra'}
            if case == 'Eq':
                cur_t = '%x'; tgt_t = '%x'; new_t = '%x'
            elif case == 'Behind':
                cur_t = '%x %+ %g'; tgt_t = '%x'; new_t = '%x %+ %g'
            else:
                cur_t = '%x'; tgt_t = '%x %+ %g'; new_t = '%x %+ %g'
            vals = {'%sa': '%sa', '%se': '%se', '%re': '%re'}
            pre_vals = dict(vals); pre_vals[c] = cur_t
            post_vals = dict(vals); post_vals[c] = new_t
            pend_in = dict(pend); pend_in[tgt] = tgt_t
            def mode(name, p):
                if name == 'rs2':
                    return f"<'rs2', ~ep, {p['pse']}, {p['pra']}>"
                if name == 'rs3':
                    return f"<'rs3', ~ep, {p['pse']}>"
                if name == 'rs1':
                    return f"<'rs1', ~ep, {p['pse']}, {p['pre']}, {p['pra']}>"
                return "<'ep', ~ep, 'yes'>"
            # pending values carried forward (the one consumed by this step is dropped)
            pend_out = {'pse': '%pse', 'pre': '%pre', 'pra': '%pra'}
            prem_mode = mode(m_in, pend_in)
            concl_mode = mode(m_out, pend_out)
            last = ", Resynced(~me)" if m_out == 'ep' else ""
            out.append(f'''rule Burn_{cur}_{case}:
  [ St(~me, ~peer, $r, {pre_vals['%sa']}, {pre_vals['%se']}, %ra, {pre_vals['%re']}, {prem_mode}) ]
  --[ Burned(~me){last} ]->
  [ St(~me, ~peer, $r, {post_vals['%sa']}, {post_vals['%se']}, %ra, {post_vals['%re']}, {concl_mode}) ]
''')
    return '\n'.join(out)

HS = r'''
/* ---------------------------------------------------------------- handshake */

// Initiator::start: needs a synced endpoint; spends the next slot on the hello (the session hash
// key and the hello's pad) and names both send cursors.
rule IStart:
  let body = <'H', 'IT', 'I', ~sid, %sa, %se>
      hI = <body, mac(kh(~me, %sa), ph(~me, %sa), <'hello', body>)>
  in
  [ St(~me, ~peer, 'I', %sa, %se, %ra, %re, <'ep', ~ep, 'yes'>), Fr(~sid) ]
  --[ UseAuth(~me, %sa, 'hello'), IStarted(~me, ~peer, ~sid, hI), SidCreated(~sid) ]->
  [ St(~me, ~peer, 'I', %sa %+ %1, %se, %ra, %re, <'iw', ~ep, ~sid, kh(~me, %sa), hI>),
    ITok(~sid), Out(hI) ]

// Responder::accept. A hello whose cursors are ahead of this side's copies is verified against the
// slot it names, without spending, and then followed: the copies burn forward to the hello's
// cursors (RFollow, one rule per case: authentication ahead by a gap, encryption ahead, both). The
// catch-up bounds only refuse more, so any gap is allowed. Cursors behind this side's copies match
// no rule (refused). A hello at this side's copies (RAccept) is verified, its slot spent, and the
// next send slot spent on the responder's own hello, tagged over its header and the initiator's
// complete hello. The code burns and then spends in one call; a crash between the two leaves the
// state RFollow produces.
'''

def gap(case, v, g):
    return v if case.endswith('0') else f'{v} %+ {g}'

def raccept():
    out = []
    for A, E in (('A1', 'E0'), ('A0', 'E1'), ('A1', 'E1')):
        a = gap(A, '%ra', '%da'); e = gap(E, '%re', '%de')
        out.append(f'''rule RFollow_{A}{E}:
  let bodyI = <'H', 'IT', 'I', ~sid, {a}, {e}>
      hI = <bodyI, mac(kh(~peer, {a}), ph(~peer, {a}), <'hello', bodyI>)>
  in
  [ St(~me, ~peer, 'R', %sa, %se, %ra, %re, <'ep', ~ep, 'yes'>), In(hI) ]
  --[ Followed(~me) ]->
  [ St(~me, ~peer, 'R', %sa, %se, {a}, {e}, <'ep', ~ep, 'yes'>) ]
''')
    out.append('''rule RAccept:
  let bodyI = <'H', 'IT', 'I', ~sid, %ra, %re>
      hI = <bodyI, mac(kh(~peer, %ra), ph(~peer, %ra), <'hello', bodyI>)>
      bodyR = <'H', 'IT', 'R', ~sid, %sa, %se>
      hR = <bodyR, mac(kh(~me, %sa), ph(~me, %sa), <'hello', bodyR, hI>)>
  in
  [ St(~me, ~peer, 'R', %sa, %se, %ra, %re, <'ep', ~ep, 'yes'>), In(hI) ]
  --[ RecvUse(~peer, %ra, 'hello'), UseAuth(~me, %sa, 'hello'), RAccepted(~peer, ~me, ~sid, hI, hR) ]->
  [ St(~me, ~peer, 'R', %sa %+ %1, %se, %ra %+ %1, %re,
       <'rw', ~ep, ~sid, kh(~me, %sa), kh(~peer, %ra), hI, hR>),
    RTok(~me, ~sid), Out(hR) ]
''')
    return '\n'.join(out)

IF = r'''
// Initiator::finish: the responder's hello must carry this session's id; checked, followed
// (IFollow) and spent as above; then the finished message under the session key with the next send
// slot's pad, tagged over both complete hellos.
'''

def ifinish():
    out = []
    for A, E in (('A1', 'E0'), ('A0', 'E1'), ('A1', 'E1')):
        a = gap(A, '%ra', '%da'); e = gap(E, '%re', '%de')
        out.append(f'''rule IFollow_{A}{E}:
  let bodyR = <'H', 'IT', 'R', ~sid, {a}, {e}>
      hR = <bodyR, mac(kh(~peer, {a}), ph(~peer, {a}), <'hello', bodyR, hI>)>
  in
  [ St(~me, ~peer, 'I', %sa, %se, %ra, %re, <'iw', ~ep, ~sid, kI, hI>), In(hR) ]
  --[ Followed(~me), IWaitSt(~me, %se, hI) ]->
  [ St(~me, ~peer, 'I', %sa, %se, {a}, {e}, <'iw', ~ep, ~sid, kI, hI>) ]
''')
    out.append('''rule IFinish:
  let bodyR = <'H', 'IT', 'R', ~sid, %ra, %re>
      hR = <bodyR, mac(kh(~peer, %ra), ph(~peer, %ra), <'hello', bodyR, hI>)>
      fin = <'F', ~sid, mac(kI, ph(~me, %sa), <'fin', hI, hR>)>
  in
  [ St(~me, ~peer, 'I', %sa, %se, %ra, %re, <'iw', ~ep, ~sid, kI, hI>), In(hR), ITok(~sid) ]
  --[ RecvUse(~peer, %ra, 'hello'), UseAuth(~me, %sa, 'pad'), IWaitSt(~me, %se, hI),
      IFinished(~me, ~peer, ~sid, hI, hR), SessBase(~me, ~sid, %se, %re, hI, hR) ]->
  [ St(~me, ~peer, 'I', %sa %+ %1, %se, %ra %+ %1, %re,
       <'ss', ~ep, ~sid, kI, kh(~peer, %ra), %1, %1, 'open', 'open', %se, %re>),
    Out(fin) ]
''')
    return '\n'.join(out)

REST = r'''
// Responder::finish: checked against the pad at this side's cursor, without spending, then spent.
rule RFinish:
  [ St(~me, ~peer, 'R', %sa, %se, %ra, %re, <'rw', ~ep, ~sid, kR, kI, hI, hR>),
    In(<'F', ~sid, mac(kI, ph(~peer, %ra), <'fin', hI, hR>)>), RTok(~me, ~sid) ]
  --[ RecvUse(~peer, %ra, 'pad'), RFinished(~peer, ~me, ~sid, hI, hR), SessBase(~me, ~sid, %se, %re, hI, hR) ]->
  [ St(~me, ~peer, 'R', %sa, %se, %ra %+ %1, %re,
       <'ss', ~ep, ~sid, kR, kI, %1, %1, 'open', 'open', %se, %re>) ]

// abandon and into_endpoint give the pools back. With witnessed pools the endpoint stays synced;
// without a restore, an unwitnessed endpoint's behaviours (it follows nothing and resyncs first)
// are a subset of these.
rule IAbandon:
  [ St(~me, ~peer, 'I', %sa, %se, %ra, %re, <'iw', ~ep, ~sid, kI, hI>), ITok(~sid) ]
  --[ Abandoned(~me, ~sid), IWaitSt(~me, %se, hI) ]->
  [ St(~me, ~peer, 'I', %sa, %se, %ra, %re, <'ep', ~ep, 'yes'>) ]

rule RAbandon:
  [ St(~me, ~peer, 'R', %sa, %se, %ra, %re, <'rw', ~ep, ~sid, kR, kI, hI, hR>), RTok(~me, ~sid) ]
  --[ Abandoned(~me, ~sid) ]->
  [ St(~me, ~peer, 'R', %sa, %se, %ra, %re, <'ep', ~ep, 'yes'>) ]

// A restart, or a handshake that failed and dropped the endpoint: the party is reopened from any
// mode, unsynced, in a new epoch (its requests and session keys are gone). The pools keep their
// cursors.
rule Reopen:
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, mode), Fr(~ep2) ]
  --[ Reopened(~me) ]->
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep2, 'no'>), !Epoch(~me, $r, ~ep2) ]

// Any cursor of an endpoint may move forward without being used: a witnessed pool reopens at its
// witness floor, and a failure part way through a seal, a finish, a catch-up or a resync leaves some
// cursors spent and others not, with the endpoint reopened, or given back by into_endpoint, or kept
// (a failed resync), synced or not. One rule per cursor; the gap is any number.
rule Waste_SA:
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, syn>), In(%g) ]
  --[ Wasted(~me) ]->
  [ St(~me, ~peer, $r, %sa %+ %g, %se, %ra, %re, <'ep', ~ep, syn>) ]

rule Waste_SE:
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, syn>), In(%g) ]
  --[ Wasted(~me) ]->
  [ St(~me, ~peer, $r, %sa, %se %+ %g, %ra, %re, <'ep', ~ep, syn>) ]

rule Waste_RA:
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, syn>), In(%g) ]
  --[ Wasted(~me) ]->
  [ St(~me, ~peer, $r, %sa, %se, %ra %+ %g, %re, <'ep', ~ep, syn>) ]

rule Waste_RE:
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, syn>), In(%g) ]
  --[ Wasted(~me) ]->
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re %+ %g, <'ep', ~ep, syn>) ]

rule IntoEndpoint:
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ss', ~ep, ~sid, ks, kr, %ss, %rs, sc, rc, %se0, %re0>) ]
  --[ Ended(~me, ~sid) ]->
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, 'yes'>) ]

/* ---------------------------------------------------------------- records */

// Session::seal: a fresh frame encrypted with the next encryption segment; the tag, under the
// session key with the next slot's pad, covers the header and the ciphertext.
rule Seal:
  let hdr = <'rec', ~sid, $r, %ss, otp(<'data', ~m>, eh(~me, %se))>
  in
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re,
       <'ss', ~ep, ~sid, ks, kr, %ss, %rs, 'open', rc, %se0, %re0>), Fr(~m) ]
  --[ UseAuth(~me, %sa, 'pad'), UseEnc(~me, %se),
      SessSt(~me, ~sid, %ss, %rs, %se, %re, %se0, %re0),
      Sent(~me, ~sid, %ss, <'data', ~m>, %se), SentData(~m) ]->
  [ St(~me, ~peer, $r, %sa %+ %1, %se %+ %1, %ra, %re,
       <'ss', ~ep, ~sid, ks, kr, %ss %+ %1, %rs, 'open', rc, %se0, %re0>),
    Out(<hdr, mac(ks, ph(~me, %sa), hdr)>) ]

// Session::close: the authenticated close record; nothing more is sent in this direction.
rule Close:
  let hdr = <'rec', ~sid, $r, %ss, otp('close', eh(~me, %se))>
  in
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re,
       <'ss', ~ep, ~sid, ks, kr, %ss, %rs, 'open', rc, %se0, %re0>) ]
  --[ UseAuth(~me, %sa, 'pad'), UseEnc(~me, %se),
      SessSt(~me, ~sid, %ss, %rs, %se, %re, %se0, %re0),
      Sent(~me, ~sid, %ss, 'close', %se) ]->
  [ St(~me, ~peer, $r, %sa %+ %1, %se %+ %1, %ra, %re,
       <'ss', ~ep, ~sid, ks, kr, %ss %+ %1, %rs, 'closed', rc, %se0, %re0>),
    Out(<hdr, mac(ks, ph(~me, %sa), hdr)>) ]

// Session::open: session id, direction and sequence number must be this session's next; the tag is
// checked against the pad at this side's cursor, without spending; then both pads are spent and the
// frame decrypted with the segment at this side's encryption cursor. Whatever that gives is
// received. A record that decrypts to the close frame also ends the peer's direction (OpenClose).
rule Open:
  let hdr = <'rec', ~sid, $q, %rs, ct>
  in
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re,
       <'ss', ~ep, ~sid, ks, kr, %ss, %rs, sc, 'open', %se0, %re0>),
    In(<hdr, mac(kr, ph(~peer, %ra), hdr)>) ]
  --[ IsPeer($r, $q), RecvUse(~peer, %ra, 'pad'),
      SessSt(~me, ~sid, %ss, %rs, %se, %re, %se0, %re0),
      Received(~peer, ~me, ~sid, %rs, dec(ct, eh(~peer, %re)), %re) ]->
  [ St(~me, ~peer, $r, %sa, %se, %ra %+ %1, %re %+ %1,
       <'ss', ~ep, ~sid, ks, kr, %ss, %rs %+ %1, sc, 'open', %se0, %re0>) ]

rule OpenClose:
  let hdr = <'rec', ~sid, $q, %rs, otp('close', eh(~peer, %re))>
  in
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re,
       <'ss', ~ep, ~sid, ks, kr, %ss, %rs, sc, 'open', %se0, %re0>),
    In(<hdr, mac(kr, ph(~peer, %ra), hdr)>) ]
  --[ IsPeer($r, $q), RecvUse(~peer, %ra, 'pad'),
      SessSt(~me, ~sid, %ss, %rs, %se, %re, %se0, %re0),
      Received(~peer, ~me, ~sid, %rs, 'close', %re), ClosedBy(~peer, ~sid, %rs) ]->
  [ St(~me, ~peer, $r, %sa, %se, %ra %+ %1, %re %+ %1,
       <'ss', ~ep, ~sid, ks, kr, %ss, %rs %+ %1, sc, 'closed', %se0, %re0>) ]

'''

with open(OUT, 'w') as f:
    f.write(H)
    f.write(resync_rules())
    f.write(HS)
    f.write(raccept())
    f.write(IF)
    f.write(ifinish())
    f.write(REST)
    f.write(open(LEMMAS).read())
    f.write('\nend\n')
