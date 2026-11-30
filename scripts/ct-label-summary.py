#!/usr/bin/env python3
"""Summarise the two labelling passes of a false-alarm sample (docs/ct-evaluation.md §4.1).

For each sample: counts per category with 95 % Wilson intervals for each pass, the agreement of the
passes (raw and Cohen's kappa), every disagreement with both bases, per-brand counts, and the share
extrapolated to all unconfirmed warn-level names. Reads only name and brands from fp-sample.csv.
Run with `python3 -I`.

usage: ct-label-summary.py pass1.csv pass2.csv NAME=sample.csv:FLAGGED_WARN:CONFIRMED_WARN ...
"""
import csv
import math
import sys
from collections import Counter

CATS = ["brand-owned", "other-legitimate", "likely-phishing", "unknown"]


def wilson(k, n, z=1.959964):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - h) / d, (c + h) / d)


def fmt(k, n):
    lo, hi = wilson(k, n)
    return f"{k} / {n} ({100 * k / n:.1f} %, 95 % CI {100 * lo:.1f}–{100 * hi:.1f} %)"


def kappa(a, b):
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[c] * cb[c] for c in CATS) / (n * n)
    return po, (po - pe) / (1 - pe) if pe < 1 else float("nan")


def read(path, key="name"):
    return {r[key]: r for r in csv.DictReader(open(path, encoding="utf-8"))}


p1, p2 = read(sys.argv[1]), read(sys.argv[2])
assert set(p1) == set(p2), "the passes cover different names"
for name, row in p2.items():
    assert row["label"] in CATS, (name, row["label"])
out = []
for spec in sys.argv[3:]:
    tag, rest = spec.split("=", 1)
    path, flagged, confirmed = rest.rsplit(":", 2)
    flagged, confirmed = int(flagged), int(confirmed)
    sample = list(csv.DictReader(open(path, encoding="utf-8")))
    names = [r["name"] for r in sample]
    l1 = [p1[n]["label"] for n in names]
    l2 = [p2[n]["label"] for n in names]
    n = len(names)
    out.append(f"### Sample `{tag}` ({n} names)\n")
    out.append("| Category | Pass 1 | Pass 2 |\n|---|---|---|")
    c1, c2 = Counter(l1), Counter(l2)
    for c in CATS:
        out.append(f"| {c} | {fmt(c1[c], n)} | {fmt(c2[c], n)} |")
    po, k = kappa(l1, l2)
    out.append(f"\nAgreement of the two passes: {sum(x == y for x, y in zip(l1, l2))} / {n} ({100 * po:.1f} %), Cohen's kappa {k:.3f}.\n")
    unconf = flagged - confirmed
    out.append(f"Unconfirmed warn-level names: {flagged:,} flagged − {confirmed:,} confirmed = {unconf:,}. Pooled shares applied to that total (the sample is allocated proportionally, so the pooled share is approximately unbiased; stratum sizes are not in the report):\n")
    out.append("| Category | Pass 1 | Pass 2 |\n|---|---|---|")
    for c in CATS:
        lo1, hi1 = wilson(c1[c], n)
        lo2, hi2 = wilson(c2[c], n)
        out.append(f"| {c} | {round(unconf * c1[c] / n):,} ({round(unconf * lo1):,}–{round(unconf * hi1):,}) | {round(unconf * c2[c] / n):,} ({round(unconf * lo2):,}–{round(unconf * hi2):,}) |")
    out.append("\nBy the first brand of the name (counts per pass: pass 1 / pass 2):\n")
    out.append("| Brand | n | " + " | ".join(CATS) + " |\n|---|---|" + "---|" * len(CATS))
    by = {}
    for r, a, b in zip(sample, l1, l2):
        br = r["brands"].split()[0] if r["brands"] else "(none)"
        d = by.setdefault(br, [0, Counter(), Counter()])
        d[0] += 1
        d[1][a] += 1
        d[2][b] += 1
    for br, (m, x, y) in sorted(by.items(), key=lambda kv: -kv[1][0]):
        out.append(f"| {br} | {m} | " + " | ".join(f"{x[c]} / {y[c]}" for c in CATS) + " |")
    out.append("")
dis = [(nm, p1[nm], p2[nm]) for nm in sorted(p1) if p1[nm]["label"] != p2[nm]["label"]]
po, k = kappa([p1[n]["label"] for n in sorted(p1)], [p2[n]["label"] for n in sorted(p1)])
out.append(f"### Both samples together ({len(p1)} distinct names)\n")
out.append(f"Agreement {len(p1) - len(dis)} / {len(p1)} ({100 * po:.1f} %), Cohen's kappa {k:.3f}. Disagreements: {len(dis)}.\n")
if dis:
    out.append("| Name | Pass 1 | Pass 2 | Pass 1 basis | Pass 2 basis |\n|---|---|---|---|---|")
    for nm, a, b in dis:
        out.append(f"| `{nm}` | {a['label']} | {b['label']} | {a['basis']} | {b['basis']} |")
print("\n".join(out))
