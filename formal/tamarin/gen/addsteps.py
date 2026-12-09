#!/usr/bin/env python3
"""Insert SA/SE/RA/RE step actions (old, new) into every rule that consumes and produces St."""
import re, sys
s = open(sys.argv[1]).read()

def split_args(t):
    out=[];depth=0;cur=''
    for ch in t:
        if ch in '(<': depth+=1
        if ch in ')>': depth-=1
        if ch==',' and depth==0: out.append(cur.strip()); cur=''
        else: cur+=ch
    out.append(cur.strip()); return out

def find_st(block):
    i = block.find('St(')
    if i < 0: return None
    d=0
    for k in range(i+2, len(block)):
        if block[k] in '(<': d+=1
        if block[k] in ')>': d-=1
        if d==0: return split_args(block[i+3:k])
    return None

out=[]; pos=0
for m in re.finditer(r'rule (\w+):(.*?)(?=\nrule |\n/\* -{10,}|\Z)', s, re.S):
    name, body = m.group(1), m.group(2)
    if '--[' not in body or name == 'NewLane':
        continue
    prem = body[:body.index('--[')]
    concl = body[body.index(']->'):]
    a = find_st(prem); b = find_st(concl)
    if a is None or b is None:
        continue
    me = a[0]
    acts = (f"SA({me}, {a[3]}, {b[3]}), SE({me}, {a[4]}, {b[4]}),\n      "
            f"RA({me}, {a[5]}, {b[5]}), RE({me}, {a[6]}, {b[6]})")
    nb = body.replace('--[ ', '--[ ' + acts + ',\n      ', 1)
    out.append((m.start(2), m.end(2), nb))
for st, en, nb in reversed(out):
    s = s[:st] + nb + s[en:]
open(sys.argv[1], 'w').write(s)
print(len(out), 'rules')
