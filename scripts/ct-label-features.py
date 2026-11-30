#!/usr/bin/env python3
"""Feature table for labelling the CT evaluation's false-alarm samples (docs/ct-evaluation.md §4.1).

Reads fp-sample.csv files, keeps ONLY the `name` and `brands` columns (the protocol forbids the
verdict, risk_score_bp, codes and phishunt_listed columns, and any feed confirmation), and adds
what the protocol allows: the registrable domain (Public Suffix List), the Majestic Million rank of
that domain, whether it is on the brand's documented list (the evidence bundle's `legitimate`
domains), lure words, and a structural lookalike test. No DNS lookup or HTTP request is made to any
host in the sample. Run with `python3 -I`.

usage: ct-label-features.py --psl psl.dat --majestic majestic_million.csv --brands brands.json \
           --out features.csv  sample1.csv [sample2.csv ...]
"""
import argparse
import csv
import json
import sys

LURE = (
    "login", "signin", "secure", "verify", "verification", "account", "support", "wallet", "recover",
    "recovery", "update", "billing", "password", "suspend", "unlock", "confirm", "helpdesk", "claim",
)
HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})


def load_psl(path):
    rules, exc = set(), set()
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        (exc if line.startswith("!") else rules).add(line.lstrip("!"))
    return rules, exc


def registrable(name, psl):
    rules, exc = psl
    labels = name.lower().rstrip(".").split(".")
    n = len(labels)
    suffix_len = 1
    for i in range(n):
        cand = ".".join(labels[i:])
        wild = ".".join(["*"] + labels[i + 1:])
        if cand in exc:
            suffix_len = n - i - 1
            break
        if cand in rules or wild in rules:
            suffix_len = n - i
            break
    if n <= suffix_len:
        return name.lower()
    return ".".join(labels[n - suffix_len - 1:])


def lev(a, b, cap=3):
    if abs(len(a) - len(b)) >= cap:
        return cap
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return min(prev[-1], cap)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--psl", required=True)
    ap.add_argument("--majestic", required=True)
    ap.add_argument("--brands", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("samples", nargs="+")
    a = ap.parse_args()

    psl = load_psl(a.psl)
    brands = {b["name"]: b for b in json.load(open(a.brands))}
    rank = {}
    for r in csv.DictReader(open(a.majestic, encoding="utf-8")):
        rank[r["Domain"].lower()] = int(r["GlobalRank"])

    rows = {}
    for s in a.samples:
        tag = s.split("/")[-2] if "/" in s else s
        for r in csv.DictReader(open(s, encoding="utf-8")):
            e = rows.setdefault(r["name"], {"brands": r["brands"], "samples": set()})
            e["samples"].add(tag)

    out = csv.writer(open(a.out, "w", newline="", encoding="utf-8"))
    out.writerow([
        "name", "brands", "samples", "registrable", "majestic_rank", "on_brand_list", "brand_list_domain",
        "lure_words", "lookalike_of", "same_label_other_suffix", "punycode",
    ])
    for name in sorted(rows):
        e = rows[name]
        rd = registrable(name, psl)
        legit = {d: b for b in e["brands"].split() for d in brands.get(b, {}).get("legitimate", [])}
        on_list = [d for d in legit if rd == d or rd.endswith("." + d) or name == d or name.endswith("." + d)]
        lure = [w for w in LURE if w in name.lower()]
        label = rd.split(".")[0]
        look = ""
        same_label = ""
        for d in legit:
            if rd == d or on_list:
                continue
            # §4.1 (b): the registrable domain within edit distance 2 of a listed domain, or a
            # homoglyph form of it. The whole registrable domain is compared, not its first label.
            if lev(rd, d) <= 2 or lev(rd.translate(HOMOGLYPH), d) <= 2:
                look = d
                break
        for d in legit:
            if not on_list and rd != d and label == d.split(".")[0]:
                same_label = d
                break
        out.writerow([
            name, e["brands"], "+".join(sorted(e["samples"])), rd, rank.get(rd, ""),
            "yes" if on_list else "no", on_list[0] if on_list else "", " ".join(lure), look, same_label,
            "yes" if "xn--" in name else "no",
        ])
    print(f"{len(rows)} distinct names", file=sys.stderr)


if __name__ == "__main__":
    main()
