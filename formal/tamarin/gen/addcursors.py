#!/usr/bin/env python3
"""Add per-cursor facts CSA/CSE/CRA/CRE(me, value) next to St: a rule consumes and reproduces one
only when it changes that cursor, so every occurrence strictly increases it."""
import re, sys
from addsteps_lib import split_args, find_st_span
s = open(sys.argv[1]).read()
NAMES = ['CSA', 'CSE', 'CRA', 'CRE']
edits = []
for m in re.finditer(r'rule (\w+):(.*?)(?=\nrule |\n/\* -{10,}|\nlemma |\Z)', s, re.S):
    name, body = m.group(1), m.group(2)
    if '--[' not in body and '-->' not in body:
        continue
    arrow = body.index('--[') if '--[' in body else body.index('-->')
    prem, rest = body[:arrow], body[arrow:]
    pa = find_st_span(prem)
    concl_at = rest.index(']->') if ']->' in rest else rest.index('-->')
    cb = find_st_span(rest[concl_at:])
    if name == 'NewLane':
        # both parties start at %1
        add = ',\n    ' + ', '.join(f'{n}(~dI, %1)' for n in NAMES) + ',\n    ' + ', '.join(f'{n}(~dR, %1)' for n in NAMES)
        # insert before the closing ] of the conclusion
        close = body.rindex(']')
        nb = body[:close].rstrip() + add + ' ]' + body[close+1:]
        edits.append((m.start(2), m.end(2), nb)); continue
    if pa is None or cb is None:
        continue
    a = split_args(pa); b = split_args(cb)
    me = a[0]
    prem_add = []; concl_add = []
    for k, n in enumerate(NAMES):
        if a[3 + k].replace(' ', '') != b[3 + k].replace(' ', ''):
            prem_add.append(f'{n}({me}, {a[3+k]})'); concl_add.append(f'{n}({me}, {b[3+k]})')
    if not prem_add:
        continue
    # premise list: first '[' ... matching ']' before the arrow
    p_open = prem.index('[')
    p_close = prem.rindex(']')
    new_prem = prem[:p_close].rstrip() + ',\n    ' + ', '.join(prem_add) + ' ]' + prem[p_close+1:]
    c_open = rest.index('[', concl_at)
    c_close = rest.rindex(']')
    new_rest = rest[:c_close].rstrip() + ',\n    ' + ', '.join(concl_add) + ' ]' + rest[c_close+1:]
    edits.append((m.start(2), m.end(2), new_prem + new_rest))
for st, en, nb in reversed(edits):
    s = s[:st] + nb + s[en:]
open(sys.argv[1], 'w').write(s)
print(len(edits), 'rules got cursor facts')
