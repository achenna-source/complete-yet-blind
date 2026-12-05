# -*- coding: utf-8 -*-
"""NVD snapshot for the oracle: for each vendor:product, all CVEs whose configurations cite it (NVD API 2.0,
virtualMatchString), keeping only the cpeMatch entries of that product. Without an API key the NVD allows five
requests per 30 s, so requests are spaced by 6.5 s. Cached per product in nvd/. Usage: python fetch_nvd.py products.txt"""
import json, os, sys, time, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
NVD = os.path.join(HERE, "nvd"); os.makedirs(NVD, exist_ok=True)
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = {"User-Agent": "fw-sbom-study/0.1"}


def fetch(vendor, product):
    path = os.path.join(NVD, "%s__%s.json" % (vendor, product))
    if os.path.exists(path):
        return
    vms = "cpe:2.3:a:%s:%s" % (vendor, product)
    start, out = 0, []
    while True:
        url = "%s?%s" % (API, urllib.parse.urlencode(dict(virtualMatchString=vms, resultsPerPage=2000, startIndex=start)))
        for k in range(6):
            try:
                time.sleep(6.5)
                with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=180) as r:
                    d = json.loads(r.read())
                break
            except Exception as e:
                print("retry", vendor, product, e, flush=True); time.sleep(30 * (k + 1))
        else:
            raise RuntimeError(url)
        for v in d.get("vulnerabilities", []):
            c = v["cve"]
            matches = []
            for conf in c.get("configurations", []):
                for node in conf.get("nodes", []):
                    for m in node.get("cpeMatch", []):
                        parts = m.get("criteria", "").split(":")
                        if len(parts) > 5 and parts[3] == vendor and parts[4] == product:
                            matches.append({k2: m.get(k2) for k2 in ("vulnerable", "criteria", "versionStartIncluding",
                                            "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")})
            out.append(dict(id=c["id"], published=c.get("published"), status=c.get("vulnStatus"), matches=matches))
        start += d.get("resultsPerPage", 0)
        if start >= d.get("totalResults", 0) or not d.get("resultsPerPage"):
            break
    json.dump(dict(vendor=vendor, product=product, fetched=time.strftime("%Y-%m-%d"), cves=out), open(path, "w"))
    print(vendor, product, len(out), flush=True)


def main():
    prods = sorted({l.strip() for l in open(sys.argv[1], encoding="utf-8") if l.strip()})
    for k, p in enumerate(prods):
        vendor, product = p.split(":")[:2]
        fetch(vendor, product)
        if k % 20 == 0:
            print("progress", k, "/", len(prods), flush=True)


if __name__ == "__main__":
    main()
