# -*- coding: utf-8 -*-
"""Streams kaggle_out/oraw_sum/oraw/oraw_results.json (303 MB, written with indent=0, one key per line) and writes one
compact match list per release and target to kaggle_out/oraw/compact/, keeping the 'raw' condition only (the SBOM
exactly as published). Matches are deduplicated per (package, CVE); kernel modules are folded into one 'kmod-*' entry
per CVE, since the analysis counts distinct CVEs and classifies a CVE as a kernel CVE when all its packages are kernel
packages. Also records, per image, the number of raw matches and of converted matches (to report that the CPE 2.2 to
2.3 conversion changes nothing)."""
import json, os, re, sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "kaggle_out", "oraw_sum", "oraw", "oraw_results.json")
DST = os.path.join(ROOT, "kaggle_out", "oraw", "compact")
os.makedirs(DST, exist_ok=True)
KV = re.compile(r'^"(\w+)":\s*(.*?),?$')


os.makedirs(os.path.join(DST, "conv"), exist_ok=True)


def flush(rel, tgt, recs, summary):
    """recs: {section: {(pkg, cve): (version, related ids)}}; 'raw' goes to compact/, 'converted' (condition O, CPE 2.3)
    to compact/conv/."""
    if rel is None:
        return
    for section, sub in (("raw", ""), ("converted", "conv")):
        out = [dict(pkg=p, ver=v, cve=c, related=sorted(r)) for (p, c), (v, r) in sorted(recs.get(section, {}).items())]
        json.dump(out, open(os.path.join(DST, sub, "%s_%s.json" % (rel, tgt.replace("/", "-"))), "w", encoding="utf-8"))
        summary[rel + " " + tgt]["distinct_" + section] = len(out)


def main():
    summary = defaultdict(dict)
    rel = tgt = section = None
    recs = {}
    cur = {}
    in_related = False
    with open(SRC, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if in_related:
                if s.startswith("]"):
                    in_related = False
                    continue
                if section and cur.get("key") in recs.get(section, {}):
                    recs[section][cur["key"]][1].add(s.strip('",'))
                continue
            m = KV.match(s)
            if not m:
                continue
            k, v = m.group(1), m.group(2)
            if k == "release":
                flush(rel, tgt, recs, summary)
                rel, tgt, section, recs = json.loads(v), None, None, {}
            elif k == "target":
                tgt = json.loads(v)
            elif k in ("raw", "converted"):
                section = k
            elif k == "n" and section:
                summary[rel + " " + tgt][section + "_n"] = None if v == "null" else int(v)
            elif k == "pkg":
                cur = dict(pkg=json.loads(v))
            elif k == "ver":
                cur["ver"] = json.loads(v)
            elif k == "cve":
                cur["cve"] = json.loads(v)
                if section:
                    p = "kmod-*" if cur["pkg"].startswith("kmod-") else cur["pkg"]
                    cur["key"] = (p, cur["cve"])
                    recs.setdefault(section, {}).setdefault(cur["key"], (cur.get("ver", ""), set()))
            elif k == "related":
                if v.startswith("[") and not v.startswith("[]"):
                    in_related = True
    flush(rel, tgt, recs, summary)
    json.dump(summary, open(os.path.join(DST, "_summary.json"), "w", encoding="utf-8"), indent=1)
    print(len(summary), "images;", sum(1 for x in summary.values() if x.get("raw_n") == x.get("converted_n")), "with raw n = converted n")


if __name__ == "__main__":
    sys.exit(main())
