# -*- coding: utf-8 -*-
"""cpe_map.json: release -> {binary package name: CPE 2.2 URI declared by OpenWrt}.
opkg releases (21.02 to 24.10): the CPE-ID field of the official package indexes.
25.12 (apk, index without CPE): binary names from the official index.json files, mapped to PKG_CPE_ID of the source
Makefile at the release commit (exact binary name, else the name without its ABI suffix).
Also reports, on 24.10.8, how often the Makefile route agrees with the index (validation of the 25.12 route)."""
import json, os, re, sys, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
META = os.path.join(HERE, "meta")
OUT = os.path.join(HERE, "dataset"); os.makedirs(OUT, exist_ok=True)
UA = {"User-Agent": "fw-sbom-study/0.1"}


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
        return r.read()


def makefile_route(meta):
    """binary name -> PKG_CPE_ID; installed names also carry the ABI version (libmbedtls -> libmbedtls21), so both
    forms are registered; a source with a declared CPE wins over one without."""
    b2 = {}
    for k, s in meta["sources"].items():
        for b in s["binaries"]:
            for name in {b, b + s["abi"]} if s["abi"] and not s["abi"].startswith("$") else {b}:
                if s["cpe"] or name not in b2:
                    b2[name] = s["cpe"]
    def look(name):
        if name in b2:
            return b2[name]
        base = re.sub(r"[-_.]?\d{6,8}$", "", name)  # date ABI suffix (libubox20230523)
        base = re.sub(r"(?<=[a-z])\d+(\.\d+)*$", "", base)  # numeric ABI suffix (libopenssl3, libmbedtls12)
        return b2.get(base, None)
    return look


def main():
    cmap, report = {}, {}
    for rel in ["21.02.7", "22.03.7", "23.05.6", "24.10.0", "24.10.8"]:
        ix = json.load(open(os.path.join(META, "index_%s.json" % rel), encoding="utf-8"))["packages"]
        cmap[rel] = {n: p["cpe"] for n, p in ix.items() if p["cpe"]}
        report[rel] = dict(source="index CPE-ID", packages=len(ix), with_cpe=len(cmap[rel]))
    # validation of the Makefile route on 24.10.8
    look = makefile_route(json.load(open(os.path.join(META, "meta_24.10.8.json"), encoding="utf-8")))
    ix = json.load(open(os.path.join(META, "index_24.10.8.json"), encoding="utf-8"))["packages"]
    agree = dis = nomatch = 0
    for n, p in ix.items():
        c = look(n)
        if c is None:
            nomatch += 1
        elif (c or "") == (p["cpe"] or ""):
            agree += 1
        else:
            dis += 1
    report["validation_24.10.8"] = dict(agree=agree, disagree=dis, no_makefile_match=nomatch)
    # 25.12: names from index.json, CPE from Makefiles
    rel = "25.12.6"
    meta = json.load(open(os.path.join(META, "meta_%s.json" % rel), encoding="utf-8"))
    look = makefile_route(meta)
    archs = json.load(open(os.path.join(META, "index_24.10.8.json"), encoding="utf-8"))["archs"]
    names = set()
    for a in archs:
        for feed in ("base", "packages", "luci", "routing", "telephony"):
            try:
                names |= set(json.loads(get("https://downloads.openwrt.org/releases/%s/packages/%s/%s/index.json" % (rel, a, feed)))["packages"])
            except Exception as e:
                print("index.json", a, feed, e)
    # installed names carry the ABI version: register the ABI-suffixed names of every source as well
    for s in meta["sources"].values():
        if s["cpe"] and s["abi"] and not s["abi"].startswith("$"):
            names |= {b + s["abi"] for b in s["binaries"]}
    cmap[rel] = {n: look(n) for n in names if look(n)}
    report[rel] = dict(source="Makefile PKG_CPE_ID via index.json names", packages=len(names), with_cpe=len(cmap[rel]))
    json.dump(cmap, open(os.path.join(OUT, "cpe_map.json"), "w", encoding="utf-8"))
    json.dump(report, open(os.path.join(META, "cpe_map_report.json"), "w"), indent=1)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
