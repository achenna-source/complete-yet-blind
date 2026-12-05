# -*- coding: utf-8 -*-
"""Condition O as published: OpenWrt's own CycloneDX SBOM per release and target, scanned by Grype exactly as
downloaded (CPE 2.2 URIs) and after conversion of its CPEs to CPE 2.3 (the form used in the main campaign).
Same pinned Grype and the same database archive as the main campaign."""
import hashlib, json, os, re, subprocess, tarfile, time, urllib.request

PINS = {"grype": "v0.122.1"}
GRYPE_DB = ("https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.10_2026-11-23T00:24:20Z_1795415312.tar.zst",
            "3d24f57cd3587e2c73f686decc7ad04b213d1f3575bcf1dd847e42df94560f14")
RELEASES = ["23.05.6", "24.10.0", "24.10.8", "25.12.6"]
TARGETS = ["ath79/generic", "lantiq/xrx200", "ramips/mt7621", "ramips/mt76x8", "ipq40xx/generic", "mvebu/cortexa9",
           "mediatek/mt7622", "rockchip/armv8", "bcm27xx/bcm2711", "x86/64"]
OUT, TMP, BIN = "/kaggle/working/oraw", "/tmp/fw", "/tmp/bin"
for d in (OUT, TMP, BIN):
    os.makedirs(d, exist_ok=True)
UA = {"User-Agent": "fw-sbom-study/0.1"}
ENV = dict(os.environ, PATH=BIN + ":" + os.environ["PATH"], GRYPE_DB_AUTO_UPDATE="false", GRYPE_DB_VALIDATE_AGE="false")


def sh(cmd, timeout=1800):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout, env=ENV)
    return p.returncode, p.stdout, p.stderr


def get(url, path=None):
    for k in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=600) as r:
                data = r.read()
            if path:
                open(path, "wb").write(data)
            return data
        except Exception as e:
            if "404" in str(e):
                raise
            time.sleep(5 * (k + 1))
    raise RuntimeError(url)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cpe23(c22, version):
    parts = c22.replace("cpe:/", "").split(":")
    part, vendor, product = (parts + ["", "", ""])[:3]
    ver = re.sub(r"[^A-Za-z0-9._\-~]", "_", version) or "*"
    return "cpe:2.3:%s:%s:%s:%s:*:*:*:*:*:*:*" % (part, vendor, product, ver)


def grype(sbom):
    out = sbom + ".grype.json"
    rc, o, e = sh("grype sbom:%s -o json --file %s -q" % (sbom, out))
    try:
        d = json.load(open(out, encoding="utf-8"))
        return [dict(pkg=m["artifact"]["name"], ver=m["artifact"]["version"], cve=m["vulnerability"]["id"],
                     related=[r.get("id") for r in m.get("relatedVulnerabilities", [])][:3]) for m in d.get("matches", [])], rc, e[-300:]
    except Exception as ex:
        return None, rc, (e or str(ex))[-300:]


def main():
    v = PINS["grype"].lstrip("v"); asset = "grype_%s_linux_amd64.tar.gz" % v
    url = "https://github.com/anchore/grype/releases/download/%s/" % PINS["grype"]
    get(url + asset, os.path.join(TMP, asset))
    want = [l.split()[0] for l in get(url + "grype_%s_checksums.txt" % v).decode().splitlines() if l.strip().endswith(asset)]
    assert want[0] == sha256(os.path.join(TMP, asset))
    with tarfile.open(os.path.join(TMP, asset)) as tf:
        m = next(x for x in tf.getmembers() if os.path.basename(x.name) == "grype"); m.name = "grype"; tf.extract(m, BIN)
    os.chmod(os.path.join(BIN, "grype"), 0o755)
    db = os.path.join(TMP, "db.tar.zst"); get(GRYPE_DB[0], db)
    assert sha256(db) == GRYPE_DB[1]
    print(sh("grype db import %s" % db)[2][-200:], flush=True)
    res = []
    for rel in RELEASES:
        for t in TARGETS:
            base = "https://downloads.openwrt.org/releases/%s/targets/%s/openwrt-%s-%s.bom.cdx.json" % (rel, t, rel, t.replace("/", "-"))
            raw = os.path.join(OUT, "%s_%s.bom.cdx.json" % (rel, t.replace("/", "-")))
            try:
                get(base, raw)
            except Exception as e:
                res.append(dict(release=rel, target=t, present=False, err=str(e)[:100])); continue
            bom = json.load(open(raw, encoding="utf-8"))
            conv = raw.replace(".bom.cdx.json", ".converted.cdx.json")
            for c in bom.get("components", []):
                if c.get("cpe", "").startswith("cpe:/"):
                    c["cpe"] = cpe23(c["cpe"], c.get("version", ""))
            json.dump(bom, open(conv, "w"))
            m_raw, rc1, e1 = grype(raw)
            m_conv, rc2, e2 = grype(conv)
            res.append(dict(release=rel, target=t, present=True, components=len(bom.get("components", [])),
                            raw=dict(rc=rc1, n=None if m_raw is None else len(m_raw), err=e1, matches=m_raw),
                            converted=dict(rc=rc2, n=None if m_conv is None else len(m_conv), err=e2, matches=m_conv)))
            print(rel, t, "raw", res[-1]["raw"]["n"], "converted", res[-1]["converted"]["n"], flush=True)
    json.dump(res, open(os.path.join(OUT, "oraw_results.json"), "w"), indent=0)


main()
