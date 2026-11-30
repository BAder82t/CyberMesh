#!/usr/bin/env python3
"""Pass 1 of the false-alarm labelling (docs/ct-evaluation.md §4.1): the protocol's rules, applied in
order, to the feature table. A few judgements the rules cannot make mechanically are listed in a
JSON file with their basis; everything else is decided by the code below. Run with `python3 -I`.

usage: ct-label-pass1.py features.csv history.json brands.json judgements.json out.csv
  judgements.json: {"docs": {registrable: {"url": ..., "brand": ..., "quote": ...}},
                    "names": {name: {"label": ..., "basis": ...}}}
Writes the label-input table (the columns a blind labeller may see) to out.csv with the pass-1
`label` and `basis` appended; the input columns are also written alone, to `<out>.input.csv`.
"""
import csv
import datetime
import json
import sys

feat, hist, brands_f, judg_f, out = sys.argv[1:6]
brands = {b["name"]: b for b in json.load(open(brands_f))}
dom2brands = {}
for b in brands.values():
    for d in b["legitimate"]:
        dom2brands.setdefault(d, set()).add(b["name"])
H = json.load(open(hist))
J = json.load(open(judg_f))


def ts(ms):
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ") if ms else ""


rows = list(csv.DictReader(open(feat, encoding="utf-8")))
inp, res = [], []
for r in rows:
    rb = set(r["brands"].split())
    h = H.get(r["registrable"], {})
    links = {d: n for d, n in h.get("brand_links", {}).items() if dom2brands.get(d, set()) & rb}
    doc_any = J["docs"].get(r["registrable"])
    doc = doc_any if doc_any and doc_any["brand"] in rb else None
    toks = [t for b in rb for t in brands[b]["tokens"] if t in r["name"].lower()]
    i = {
        "name": r["name"], "brands": r["brands"], "registrable": r["registrable"],
        "majestic_rank": r["majestic_rank"], "on_brand_list": r["on_brand_list"],
        "brand_list_domain": r["brand_list_domain"], "brand_token_in_name": " ".join(toks),
        "lure_words": r["lure_words"], "lookalike_of": r["lookalike_of"],
        "same_label_other_suffix": r["same_label_other_suffix"], "punycode": r["punycode"],
        "ct_first_logged": ts(h.get("first_ms")), "ct_certs_naming_domain": h.get("certs", ""),
        "ct_distinct_names_under_domain": h.get("distinct_names", ""),
        "ct_shared_cert_with_brand_list": ";".join(f"{d}({n})" for d, n in sorted(links.items())),
        "documented_owner_and_url": (f"{doc_any['brand']}: {doc_any['url']}" if doc_any else ""),
    }
    inp.append(i)
    j = J["names"].get(r["name"])
    if r["on_brand_list"] == "yes":
        lab, basis = "brand-owned", f"1: on the brand's list ({r['brand_list_domain']})"
    elif doc:
        lab, basis = "brand-owned", f"1: documented by the brand: {doc['url']}"
    elif links:
        lab, basis = "brand-owned", "1: shared-certificate rule: " + ";".join(f"{d}({n})" for d, n in sorted(links.items()))
    elif j:
        lab, basis = j["label"], "judgement: " + j["basis"]
    elif (toks and r["lure_words"]) or r["lookalike_of"]:
        why = []
        if toks and r["lure_words"]:
            why.append(f"3a: brand token '{toks[0]}' with lure word(s) {r['lure_words']}")
        if r["lookalike_of"]:
            why.append(f"3b: within edit distance 2 of {r['lookalike_of']}")
        lab, basis = "likely-phishing", "; ".join(why)
    else:
        lab, basis = "unknown", "4: no listed, documented, linked or structural reason"
    res.append({**i, "label": lab, "basis": basis})

with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(res[0]))
    w.writeheader()
    w.writerows(res)
with open(out + ".input.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(inp[0]))
    w.writeheader()
    w.writerows(inp)
from collections import Counter
print(Counter(r["label"] for r in res), file=sys.stderr)
