#!/usr/bin/env python3
"""Add InSession(sid) to every rule whose premise state holds a session id (modes iw, rw, ss)."""
import re, sys
s = open(sys.argv[1]).read()
n = 0
def fix(m):
    global n
    body = m.group(0)
    if '--[' not in body:
        return body
    prem = body[:body.index('--[')]
    mm = re.search(r"St\([^<]*<'(iw|rw|ss)', ~ep, (~sid)", prem)
    if not mm:
        return body
    n += 1
    return body.replace('--[ ', '--[ InSession(~sid), ', 1)
s = re.sub(r'rule \w+:.*?(?=\nrule |\n/\* -{10,}|\nlemma |\Z)', fix, s, flags=re.S)
open(sys.argv[1], 'w').write(s)
print(n, 'rules got InSession')
