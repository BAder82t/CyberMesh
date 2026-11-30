#!/usr/bin/env python3
"""CT history of given registrable domains, from a run's stored names (docs/ct-evaluation.md §4.1, source 3).

Reads the run's name lines on stdin (`<entry>\t<log time ms>\t<certificate names, space separated>\t...`),
already narrowed by `grep -F -f domains.txt`, and writes one JSON object: for each domain the first log
time seen, the number of certificates naming it, the number of distinct names under it, and the
certificates that name it together with a domain on a brand's documented list (the shared-certificate
rule of §5.1). Reads only the run's own files. Run with `python3 -I`.

usage: zcat names/*/*.tsv.gz | grep -F -f domains.txt | ct-label-ct-history.py domains.txt brands.json > out.json
"""
import json
import sys

pats = {l.strip() for l in open(sys.argv[1]) if l.strip()}
legit = {}
for b in json.load(open(sys.argv[2])):
    for d in b["legitimate"]:
        legit.setdefault(d, set()).add(b["name"])
cap = 200_000
out = {d: {"first_ms": None, "certs": 0, "names": set(), "brand_links": {}, "examples": []} for d in pats}


def suffixes(san):
    labels = san.split(".")
    for i in range(len(labels)):
        yield ".".join(labels[i:])


for line in sys.stdin:
    f = line.rstrip("\n").split("\t")
    if len(f) < 3:
        continue
    try:
        ms = int(f[1])
    except ValueError:
        continue
    sans = f[2].split()
    hits = set()
    links = set()
    for san in sans:
        for suf in suffixes(san.lower()):
            if suf in pats:
                hits.add(suf)
            if suf in legit:
                links.add(suf)
    for d in hits:
        o = out[d]
        o["certs"] += 1
        if o["first_ms"] is None or ms < o["first_ms"]:
            o["first_ms"] = ms
        if len(o["names"]) < cap:
            o["names"].update(s for s in sans if s.lower() == d or s.lower().endswith("." + d))
        for l in links:
            if l != d:
                o["brand_links"][l] = o["brand_links"].get(l, 0) + 1
                if len(o["examples"]) < 3:
                    o["examples"].append({"ms": ms, "sans": sans[:10]})

res = {}
for d, o in out.items():
    res[d] = {"first_ms": o["first_ms"], "certs": o["certs"], "distinct_names": len(o["names"]),
              "names_capped": len(o["names"]) >= cap, "brand_links": o["brand_links"], "examples": o["examples"]}
json.dump(res, sys.stdout, indent=1, sort_keys=True)
