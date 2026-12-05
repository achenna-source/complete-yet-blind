# -*- coding: utf-8 -*-
"""Minimum elements of the CycloneDX SBOM that OpenWrt publishes per release and target (condition O). Downloads the
40 SBOMs once into kaggle_out/official_bom/ (the same files the Kaggle runs scanned) and writes
analysis/out/official_bom.json with per-release shares of components carrying each element."""
import json, os, time, urllib.request
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DST = os.path.join(ROOT, "kaggle_out", "official_bom")
os.makedirs(DST, exist_ok=True)
RELEASES = ["23.05.6", "24.10.0", "24.10.8", "25.12.6"]
TARGETS = ["ath79/generic", "lantiq/xrx200", "ramips/mt7621", "ramips/mt76x8", "ipq40xx/generic", "mvebu/cortexa9",
           "mediatek/mt7622", "rockchip/armv8", "bcm27xx/bcm2711", "x86/64"]
UA = {"User-Agent": "fw-sbom-study/0.1"}


def fetch(rel, t):
    p = os.path.join(DST, "%s_%s.bom.cdx.json" % (rel, t.replace("/", "-")))
    if not os.path.exists(p):
        url = "https://downloads.openwrt.org/releases/%s/targets/%s/openwrt-%s-%s.bom.cdx.json" % (rel, t, rel, t.replace("/", "-"))
        for k in range(3):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
                    open(p, "wb").write(r.read())
                break
            except Exception as e:
                if "404" in str(e):
                    return None
                time.sleep(3 * (k + 1))
    return json.load(open(p, encoding="utf-8")) if os.path.exists(p) else None


def main():
    per = defaultdict(lambda: defaultdict(list))
    for rel in RELEASES:
        for t in TARGETS:
            b = fetch(rel, t)
            if not b:
                continue
            comps = b.get("components") or []
            n = max(1, len(comps))
            g = per[rel]
            g["spec"].append(b.get("specVersion"))
            g["components"].append(len(comps))
            g["cpe"].append(sum(bool(c.get("cpe")) for c in comps) / n)
            g["purl"].append(sum(bool(c.get("purl")) for c in comps) / n)
            g["licence"].append(sum(bool(c.get("licenses")) for c in comps) / n)
            g["supplier"].append(sum(bool(c.get("supplier") or c.get("author") or c.get("publisher")) for c in comps) / n)
            g["hash"].append(sum(bool(c.get("hashes")) for c in comps) / n)
            g["version"].append(sum(bool(c.get("version")) for c in comps) / n)
            g["dependencies"].append(1.0 if b.get("dependencies") else 0.0)
            md = b.get("metadata") or {}
            g["sbom_author"].append(1.0 if (md.get("authors") or md.get("tools") or md.get("manufacture") or md.get("supplier")) else 0.0)
            g["timestamp"].append(1.0 if md.get("timestamp") else 0.0)
    out = {}
    allv = defaultdict(list)
    for rel, g in per.items():
        out[rel] = {k: (sorted(set(v)) if k == "spec" else sum(v) / len(v)) for k, v in g.items()}
        out[rel]["n_sboms"] = len(g["components"])
        for k, v in g.items():
            allv[k] += v
    out["all"] = {k: (sorted(set(v)) if k == "spec" else sum(v) / len(v)) for k, v in allv.items()}
    out["all"]["n_sboms"] = len(allv["components"])
    json.dump(out, open(os.path.join(HERE, "out", "official_bom.json"), "w", encoding="utf-8"), indent=1)
    for rel, v in out.items():
        print(rel, v["n_sboms"], v["spec"], "cpe %.2f purl %.2f lic %.2f sup %.2f hash %.2f dep %.0f comps %.0f" % (
            v["cpe"], v["purl"], v["licence"], v["supplier"], v["hash"], v["dependencies"], v["components"]))


if __name__ == "__main__":
    main()
