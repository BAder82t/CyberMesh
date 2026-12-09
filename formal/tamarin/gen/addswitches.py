#!/usr/bin/env python3
"""Add the RESTORE configuration and the MUT_* mutations to Transport.spthy (run last).

Each switched rule becomes flat blocks (Tamarin's preprocessor does not nest): one #ifdef per
variant, then  #ifdef F1 | F2 ... #else <original> #endif. One switch at a time."""
import re
import sys
from collections import OrderedDict

s = open(sys.argv[1]).read()
variants = OrderedDict()   # rule name -> list of (flag, replacements or None, comment)


def add(name, flag, repl, comment):
    variants.setdefault(name, []).append((flag, repl, comment))


def rule_text(name):
    m = re.search(r'(?m)^rule ' + re.escape(name) + r':.*?(?=\n\n)', s, re.S)
    assert m, name
    return m.start(), m.end()


# ---- mutations -----------------------------------------------------------------------------
NB = "MUT_NO_BINDING: the responder's hello is not bound to the initiator's (neither its bytes nor its session id)."
NT = "MUT_NO_TRANSCRIPT: no transcript binding; the session id is still checked."
add('RAccept', 'MUT_NO_BINDING', [("<'hello', bodyR, hI>", "<'hello', bodyR>")], NB)
add('RAccept', 'MUT_NO_TRANSCRIPT', [("<'hello', bodyR, hI>", "<'hello', bodyR>")], NT)
for r in ('IFollow_A1E0', 'IFollow_A0E1', 'IFollow_A1E1', 'IFinish'):
    add(r, 'MUT_NO_BINDING', [("<'hello', bodyR, hI>", "<'hello', bodyR>"),
                              ("bodyR = <'H', 'IT', 'R', ~sid,", "bodyR = <'H', 'IT', 'R', ~sid2,")], NB)
    rep = [("<'hello', bodyR, hI>", "<'hello', bodyR>")]
    if r == 'IFinish':
        rep.append(("<'fin', hI, hR>", "<'fin', ~sid>"))
    add(r, 'MUT_NO_TRANSCRIPT', rep, NT)
add('RFinish', 'MUT_NO_TRANSCRIPT', [("<'fin', hI, hR>", "<'fin', ~sid>")], NT)

ND = "MUT_NO_DIR: records carry no direction and the receiver checks none."
NS = "MUT_NO_SEQ: records carry no sequence number and the receiver checks none."
CT = "MUT_CT_UNTAGGED: the record tag does not cover the ciphertext."
for r in ('Seal', 'Close'):
    add(r, 'MUT_NO_DIR', [("<'rec', ~sid, $r, %ss, ", "<'rec', ~sid, %ss, ")], ND)
    add(r, 'MUT_NO_SEQ', [("<'rec', ~sid, $r, %ss, ", "<'rec', ~sid, $r, ")], NS)
for r in ('Open', 'OpenClose'):
    add(r, 'MUT_NO_DIR', [("<'rec', ~sid, $q, %rs, ", "<'rec', ~sid, %rs, "), ("IsPeer($r, $q), ", "")], ND)
    add(r, 'MUT_NO_SEQ', [("<'rec', ~sid, $q, %rs, ", "<'rec', ~sid, $q, ")], NS)
add('Seal', 'MUT_CT_UNTAGGED', [("Out(<hdr, mac(ks, ph(~me, %sa), hdr)>)",
                                 "Out(<hdr, mac(ks, ph(~me, %sa), <'rec', ~sid, $r, %ss>)>)")], CT)
add('Close', 'MUT_CT_UNTAGGED', [("Out(<hdr, mac(ks, ph(~me, %sa), hdr)>)",
                                  "Out(<hdr, mac(ks, ph(~me, %sa), <'rec', ~sid, $r, %ss>)>)")], CT)
add('OpenClose', 'MUT_CT_UNTAGGED', [("In(<hdr, mac(kr, ph(~peer, %ra), hdr)>)",
                                      "In(<hdr, mac(kr, ph(~peer, %ra), <'rec', ~sid, $q, %rs>)>)")], CT)
add('Open', 'MUT_CT_UNTAGGED', [("In(<hdr, mac(kr, ph(~peer, %ra), hdr)>)",
                                 "In(<hdr, mac(kr, ph(~peer, %ra), <'rec', ~sid, $q, %rs>)>)"),
                                ("RecvUse(~peer, %ra, 'pad'),", "RecvUse(~peer, %ra, 'pad'), OpenedCt(~peer, ~sid, %rs, ct),")], CT)

# ---- RESTORE: unwitnessed endpoints ----------------------------------------------------------
RU = "RESTORE: unwitnessed pools follow nothing; catch-up needs every pool witnessed."
for r in ('RFollow_A1E0', 'RFollow_A0E1', 'RFollow_A1E1', 'IFollow_A1E0', 'IFollow_A0E1', 'IFollow_A1E1'):
    add(r, 'RESTORE', None, RU)
for r in ('IAbandon', 'RAbandon'):
    add(r, 'RESTORE', [("<'ep', ~ep, 'yes'>) ]", "<'ep', ~ep, 'no'>) ]")],
        "RESTORE: an unwitnessed endpoint given back by abandon must resync first.")

# ---- trimmed configurations for the existence lemmas -----------------------------------------
# Each removes rules a lemma's trace does not use. Removing rules only removes traces, so a trace
# found in a trimmed configuration is a trace of the full model.
BURNS = [f'Burn_{c}_{k}' for c in ('SE', 'SA', 'RE') for k in ('Eq', 'Behind', 'Ahead')]
FOLLOW = ['RFollow_A1E0', 'RFollow_A0E1', 'RFollow_A1E1', 'IFollow_A1E0', 'IFollow_A0E1', 'IFollow_A1E1']
RECORDS = ['Seal', 'Close', 'Open', 'OpenClose']
RESYNC = ['SyncRequest', 'SyncAnswer', 'Resync', 'Resync_Follow'] + BURNS
TRIMS = {
    'TRIM_RECORDS': RESYNC + FOLLOW + ['IAbandon', 'RAbandon', 'IntoEndpoint'],
    'TRIM_CATCH_UP': RESYNC + RECORDS + ['IFollow_A1E0', 'IFollow_A0E1', 'IFollow_A1E1', 'RAbandon',
                                         'IntoEndpoint', 'RFollow_A0E1', 'RFollow_A1E1'],
    'TRIM_IFOLLOW': RESYNC + RECORDS + [f for f in FOLLOW if f != 'IFollow_A1E0'] + ['IntoEndpoint', 'RFinish'],
    'TRIM_RESYNC': ['Close', 'Open', 'OpenClose', 'IAbandon', 'RAbandon'] + FOLLOW
                   + [b for b in BURNS if b not in ('Burn_SE_Eq', 'Burn_SA_Eq', 'Burn_RE_Ahead')],
    'TRIM_LOST_HELLO': RECORDS + ['RAccept', 'IFinish', 'RFinish', 'IntoEndpoint', 'Resync_Follow',
                                  'RAbandon']
                       + [b for b in BURNS if not b.endswith('_Eq')],
    'TRIM_BOTH_RESTORED': ['Close', 'Open', 'OpenClose', 'Resync_Follow', 'IAbandon', 'RAbandon']
                          + [b for b in BURNS if not b.endswith('_Eq')],
}
EXTRA = ['Reopen', 'Waste_SA', 'Waste_SE', 'Waste_RA', 'Waste_RE']
for flag, rules in TRIMS.items():
    for r in rules + EXTRA:
        add(r, flag, None, f'{flag}: not used by the trace its existence lemma asks for.')

# ---- apply, last rule first so that offsets stay valid -----------------------------------------
spans = sorted(((rule_text(n), n) for n in variants), reverse=True)
for (a, b), name in spans:
    orig = s[a:b]
    out, flags = '', []
    removed_by = [f for f, r, _ in variants[name] if r is None]
    for flag, repl, comment in variants[name]:
        flags.append(flag)
        if repl is None:
            out += f'#ifdef {flag}\n// {comment}\n#endif\n'
            continue
        body = orig
        for old, new in repl:
            assert old in body, (name, flag, old)
            body = body.replace(old, new)
        cond = flag + ''.join(f' & not {t}' for t in removed_by)
        out += f'#ifdef {cond}\n// {comment}\n{body}\n#endif\n'
    out += f"#ifdef {' | '.join(flags)}\n#else\n{orig}\n#endif"
    s = s[:a] + out + s[b:]

LEM = '\n/* ---------------------------------------------------------------- lemmas */'
assert LEM in s
s = s.replace(LEM, '''
#ifdef MUT_CONSUME_FIRST
// MUT_CONSUME_FIRST: the receiver spends the slot and the segment before it checks the tag; a record
// that then fails ends the session and gives the pools back.
rule OpenSpendFirst:
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re,
       <'ss', ~ep, ~sid, ks, kr, %ss, %rs, sc, 'open', %se0, %re0>),
    In(<<'rec', ~sid, $q, %rs, ct>, tag>), CRA(~me, %ra), CRE(~me, %re) ]
  --[ IsPeer($r, $q), RecvUse(~peer, %ra, 'pad'), SpentFirst(~peer, ct, tag),
      SA(~me, %sa, %sa), SE(~me, %se, %se), RA(~me, %ra, %ra %+ %1), RE(~me, %re, %re %+ %1) ]->
  [ St(~me, ~peer, $r, %sa, %se, %ra %+ %1, %re %+ %1, <'ep', ~ep, 'yes'>),
    CRA(~me, %ra %+ %1), CRE(~me, %re %+ %1) ]
#endif

#ifdef RESTORE
// A backup of a party's pools, taken while it is an endpoint: its four cursors.
rule Backup:
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, syn>) ]
  --[ BackedUp(~me),
      SA(~me, %sa, %sa), SE(~me, %se, %se), RA(~me, %ra, %ra), RE(~me, %re, %re) ]->
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, syn>), !Bk(~me, %sa, %se, %ra, %re) ]

// Restoring it (known issue #1): the pools go back to the backup's cursors, whatever was spent
// since, and the endpoint is reopened: unsynced, in a new epoch, so requests made before are gone.
rule Restore:
  [ St(~me, ~peer, $r, %sa, %se, %ra, %re, <'ep', ~ep, syn>), !Bk(~me, %a, %b, %c, %d), Fr(~ep2),
    CSA(~me, %sa), CSE(~me, %se), CRA(~me, %ra), CRE(~me, %re) ]
  --[ Restored(~me), RestoredTo(~me, %a, %b, %c, %d),
      SA(~me, %sa, %a), SE(~me, %se, %b), RA(~me, %ra, %c), RE(~me, %re, %d) ]->
  [ St(~me, ~peer, $r, %a, %b, %c, %d, <'ep', ~ep2, 'no'>), !Epoch(~me, $r, ~ep2),
    CSA(~me, %a), CSE(~me, %b), CRA(~me, %c), CRE(~me, %d) ]
#endif
''' + LEM, 1)

# The base lemmas are false once restores are possible, and reuse lemmas are assumed by every later
# proof: under RESTORE only the restore lemmas are kept.
i = s.index(LEM) + len(LEM)
s = s[:i] + '''

#ifdef RESTORE
// RESTORE: the lemmas below do not hold once pools can be restored, and are left out.
#else''' + s[i:]
WITNESS = '''
#ifdef TRIM_RECORDS
// Run with -D=TRIM_RECORDS (rules this trace does not use removed).
// A record each way, each decrypted to what was sent.
lemma reach_records:
  exists-trace
  "Ex dI dR sid f g #a #b #c #d. Sent(dI, sid, %1, f, %1)@a & Received(dI, dR, sid, %1, f, %1)@b
   & Sent(dR, sid, %1, g, %1)@c & Received(dR, dI, sid, %1, g, %1)@d
   & (All y1 y2 y3 y4 #x #y. Lane(y1, y2)@x & Lane(y3, y4)@y ==> #x = #y)
   & (All x1 x2 x3 x4 x5 #x. Sent(x1, x2, x3, x4, x5)@x ==> x3 = %1)
   & not (Ex x1 x2 #x. Abandoned(x1, x2)@x)
   & not (Ex x1 x2 #x. Ended(x1, x2)@x)
   & not (Ex x1 x2 #x. ResyncStarted(x1, x2)@x)
   & not (Ex x1 #x. Answered(x1)@x)
   & not (Ex x1 #x. Followed(x1)@x)"
#endif

#ifdef TRIM_CATCH_UP
// Run with -D=TRIM_CATCH_UP.
// A hello that was never answered is followed at the next attempt: the initiator gives up after its
// hello at slot 1, the responder burns forward past that slot to the second hello and the handshake
// completes.
lemma reach_catch_up:
  exists-trace
  "Ex dI dR sid1 sid2 t u #a #c #b. Abandoned(dI, sid1)@a & Followed(dR)@c & #a < #c & #c < #b
   & RFinished(dI, dR, sid2, <<'H', 'IT', 'I', sid2, %1 %+ %1, %1>, t>, <<'H', 'IT', 'R', sid2, %1, %1>, u>)@b
   & (All y1 y2 y3 y4 #x #y. Lane(y1, y2)@x & Lane(y3, y4)@y ==> #x = #y)
   & not (Ex x1 x2 x3 x4 x5 #x. Sent(x1, x2, x3, x4, x5)@x)
   & not (Ex x1 x6 x2 x3 x4 x5 #x. Received(x1, x6, x2, x3, x4, x5)@x)
   & not (Ex x1 x2 #x. Ended(x1, x2)@x)
   & not (Ex x1 x2 #x. ResyncStarted(x1, x2)@x)
   & not (Ex x1 #x. Answered(x1)@x)"
#endif

#ifdef TRIM_RECORDS
// A close record is received: the peer's direction ends cleanly.
lemma reach_close:
  exists-trace
  "Ex dI dR sid t u #c #f. ClosedBy(dI, sid, %1)@c
   & IFinished(dI, dR, sid, <<'H', 'IT', 'I', sid, %1, %1>, t>, <<'H', 'IT', 'R', sid, %1, %1>, u>)@f
   & (All y1 y2 y3 y4 #x #y. Lane(y1, y2)@x & Lane(y3, y4)@y ==> #x = #y)
   & (All x1 x2 x3 x4 x5 #x. Sent(x1, x2, x3, x4, x5)@x ==> x3 = %1)"
#endif

#ifdef TRIM_IFOLLOW
// Run with -D=TRIM_IFOLLOW. The responder's first hello is lost and both give up; the initiator
// follows the responder's next hello, which is one slot ahead of its copy.
lemma reach_initiator_follows:
  exists-trace
  "Ex dI dR s2 t u #c #f. Followed(dI)@c & #c < #f
   & IFinished(dI, dR, s2, <<'H', 'IT', 'I', s2, %1 %+ %1, %1>, t>,
               <<'H', 'IT', 'R', s2, %1 %+ %1, %1>, u>)@f
   & (All y1 y2 y3 y4 #x #y. Lane(y1, y2)@x & Lane(y3, y4)@y ==> #x = #y)"
#endif

#ifdef TRIM_RESYNC
// Run with -D=TRIM_RESYNC. The initiator's first record is lost and both sessions end; the
// responder asks for a resync, burns forward to the initiator's response slot and encryption
// cursor, and the next handshake completes.
lemma reach_resync_heals:
  exists-trace
  "Ex dI dR s2 t u #c #f. Followed(dR)@c & #c < #f
   & RFinished(dI, dR, s2, <<'H', 'IT', 'I', s2, %1 %+ %1 %+ %1 %+ %1 %+ %1, %1 %+ %1>, t>,
               <<'H', 'IT', 'R', s2, %1 %+ %1, %1>, u>)@f
   & (All y1 y2 y3 y4 #x #y. Lane(y1, y2)@x & Lane(y3, y4)@y ==> #x = #y)
   & (All x1 #x #y. Answered(x1)@x & Answered(x1)@y ==> #x = #y)
   & (All x1 x2 x3 #x #y. ResyncStarted(x1, x2)@x & ResyncStarted(x1, x3)@y ==> #x = #y)
   & (All x1 x2 x3 x4 x5 #x. Sent(x1, x2, x3, x4, x5)@x ==> x3 = %1)"
#endif

// Mutations that should break a property: each is checked by finding the attack as a trace, in a
// trimmed configuration, before any reuse lemma is in force.
#ifdef MUT_NO_BINDING
// Run with -D=MUT_NO_BINDING -D=TRIM_CATCH_UP. The initiator gives up its first hello; the responder's
// hello for that first session then completes the second.
lemma mut_no_binding_attack:
  exists-trace
  "Ex dI dR s1 s2 t1 t2 u #a #b. not (s1 = s2)
   & RAccepted(dI, dR, s1, <<'H', 'IT', 'I', s1, %1, %1>, t1>, <<'H', 'IT', 'R', s1, %1, %1>, u>)@a
   & IFinished(dI, dR, s2, <<'H', 'IT', 'I', s2, %1 %+ %1, %1>, t2>, <<'H', 'IT', 'R', s1, %1, %1>, u>)@b
   & (All y1 y2 y3 y4 #x #y. Lane(y1, y2)@x & Lane(y3, y4)@y ==> #x = #y)"
#endif

#ifdef MUT_CONSUME_FIRST
// Run with -D=MUT_CONSUME_FIRST -D=TRIM_RECORDS. The responder spends the slot after the finished
// message on a record its peer never sent.
lemma mut_consume_first_attack:
  exists-trace
  "Ex d #i. RecvUse(d, %1 %+ %1 %+ %1, 'pad')@i & SpentFirst(d, 'junk', 'junk')@i
   & not (Ex x #j. UseAuth(d, %1 %+ %1 %+ %1, x)@j)
   & (All y1 y2 y3 y4 #x #y. Lane(y1, y2)@x & Lane(y3, y4)@y ==> #x = #y)
   & not (Ex x1 x2 x3 x4 x5 #x. Sent(x1, x2, x3, x4, x5)@x)"
#endif

#ifdef MUT_CT_UNTAGGED
// Run with -D=MUT_CT_UNTAGGED -D=TRIM_RECORDS. The first record is accepted with the adversary's
// ciphertext under the sender's tag, so it decrypts to something the sender never sent.
lemma mut_ct_untagged_attack:
  exists-trace
  "Ex dI dR sid g t u #i #j #f. Sent(dI, sid, %1, g, %1)@j & OpenedCt(dI, sid, %1, 'junk')@i
   & IFinished(dI, dR, sid, <<'H', 'IT', 'I', sid, %1, %1>, t>, <<'H', 'IT', 'R', sid, %1, %1>, u>)@f
   & (All y1 y2 y3 y4 #x #y. Lane(y1, y2)@x & Lane(y3, y4)@y ==> #x = #y)
   & (All x1 x2 x3 x4 x5 #x. Sent(x1, x2, x3, x4, x5)@x ==> x3 = %1)"
#endif
'''
i = s.index(LEM) + len(LEM)
s = s[:i] + '\n' + WITNESS + s[i:]

assert s.rstrip().endswith('end')
s = s.rstrip()[:-3] + '''#endif

#ifdef RESTORE
// Known issue #1, both parties restored to the same moment: a segment of a send pool is used twice.
lemma restore_both_reuse_pad:
  exists-trace
  "Ex d p #i #j #a #b. UseEnc(d, %1)@i & UseEnc(d, %1)@j & #i < #j
   & RestoredTo(d, %1, %1, %1, %1)@a & RestoredTo(p, %1, %1, %1, %1)@b & not (d = p)
   & (Ex s1 s2 t1 u1 t2 u2 #f1 #f2. #f1 < #a & #b < #f2
      & IFinished(d, p, s1, <<'H', 'IT', 'I', s1, %1, %1>, t1>, <<'H', 'IT', 'R', s1, %1, %1>, u1>)@f1
      & IFinished(d, p, s2, <<'H', 'IT', 'I', s2, %1 %+ %1, %1>, t2>,
                  <<'H', 'IT', 'R', s2, %1 %+ %1, %1>, u2>)@f2)
   & (All x1 #x #y. BackedUp(x1)@x & BackedUp(x1)@y ==> #x = #y)
   & (All x1 #x #y. Restored(x1)@x & Restored(x1)@y ==> #x = #y)
   & (All x1 #x #y. Answered(x1)@x & Answered(x1)@y ==> #x = #y)
   & (All x1 x2 x3 #x #y. ResyncStarted(x1, x2)@x & ResyncStarted(x1, x3)@y ==> #x = #y)
   & (All a2 b2 c2 d2 #x #y. Lane(a2, b2)@x & Lane(c2, d2)@y ==> #x = #y)
   & (All x1 x2 x3 x4 x5 #x. Sent(x1, x2, x3, x4, x5)@x ==> x3 = %1)
   & not (Ex x1 x6 x2 x3 x4 x5 #x. Received(x1, x6, x2, x3, x4, x5)@x)
   & not (Ex x1 x2 #x. Abandoned(x1, x2)@x)"

// Known issue #1, a hello lost before its sender is restored: after a resync the next hello uses
// the same slot. Only one party is restored.
lemma restore_lost_hello_reuses_slot:
  exists-trace
  "Ex d #i #j #r. UseAuth(d, %1, 'hello')@i & UseAuth(d, %1, 'hello')@j & #i < #r & #r < #j
   & RestoredTo(d, %1, %1, %1, %1)@r & (All p #x. Restored(p)@x ==> p = d)
   & (All x1 #x #y. BackedUp(x1)@x & BackedUp(x1)@y ==> #x = #y)
   & (All x1 #x #y. Restored(x1)@x & Restored(x1)@y ==> #x = #y)
   & (All x1 #x #y. Answered(x1)@x & Answered(x1)@y ==> #x = #y)
   & (All x1 x2 x3 #x #y. ResyncStarted(x1, x2)@x & ResyncStarted(x1, x3)@y ==> #x = #y)
   & (All a2 b2 c2 d2 #x #y. Lane(a2, b2)@x & Lane(c2, d2)@y ==> #x = #y)
   & not (Ex x1 x2 x3 x4 x5 #x. Sent(x1, x2, x3, x4, x5)@x)
   & not (Ex x1 x6 x2 x3 x4 x5 #x. Received(x1, x6, x2, x3, x4, x5)@x)
   & not (Ex x1 x6 x2 x3 x4 #x. IFinished(x1, x6, x2, x3, x4)@x)"
#endif

end
'''
open(sys.argv[1], 'w').write(s)
print('switches:', ', '.join(f'{n}({len(v)})' for n, v in variants.items()))
