# -*- coding: utf-8 -*-
"""CVE List v5 records (CNA and ADP 'affected' data) for every candidate CVE of the oracle: all CVEs of the NVD
product snapshot (nvd/*.json) and every CVE reported by a scanner chain on a non-kernel package
(analysis/out/false_alarms.csv). Source: the CVE Services API of the CVE Program (cveawg.mitre.org).
Cached per CVE in cve5/<id>.json (state, CNA affected, ADP affected)."""
import csv, glob, json, os, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, "cve5"); os.makedirs(OUT, exist_ok=True)
UA = {"User-Agent": "fw-sbom-study/0.1"}

ids = set()
for f in glob.glob(os.path.join(HERE, "nvd", "*.json")):
    ids |= {c["id"] for c in json.load(open(f, encoding="utf-8"))["cves"]}
fa = os.path.join(ROOT, "analysis", "out", "false_alarms.csv")
if os.path.exists(fa):
    for r in csv.DictReader(open(fa, encoding="utf-8")):
        if r["cls"] != "kernel" and r["cve"].startswith("CVE-"):
            ids.add(r["cve"])
ids = sorted(ids)
print("candidate CVEs:", len(ids), flush=True)


def raw_url(cid):
    """Official CVE List v5 repository of the CVE Program: cves/<year>/<n//1000>xxx/<id>.json"""
    _, year, num = cid.split("-")
    return "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/%s/%dxxx/%s.json" % (year, int(num) // 1000, cid)


def one(cid):
    path = os.path.join(OUT, cid + ".json")
    if os.path.exists(path):
        return "cached"
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(raw_url(cid), headers=UA), timeout=60) as r:
                d = json.loads(r.read())
            cont = d.get("containers", {})
            rec = dict(id=cid, state=d.get("cveMetadata", {}).get("state"),
                       cna=cont.get("cna", {}).get("affected", []),
                       adp=[a for x in cont.get("adp", []) for a in (x.get("affected") or [])], source="cvelistV5")
            json.dump(rec, open(path, "w", encoding="utf-8"))
            return "ok"
        except urllib.error.HTTPError as e:
            if e.code == 404:
                json.dump(dict(id=cid, state="NOT_FOUND", cna=[], adp=[]), open(path, "w"))
                return "404"
            time.sleep(3 * (attempt + 1))
        except Exception:
            time.sleep(3 * (attempt + 1))
    return "failed"


from concurrent.futures import ThreadPoolExecutor
from collections import Counter
with ThreadPoolExecutor(max_workers=8) as ex:
    res = Counter(ex.map(one, ids))
print("result", dict(res), flush=True)
