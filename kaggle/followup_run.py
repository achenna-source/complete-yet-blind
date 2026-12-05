# -*- coding: utf-8 -*-
"""Complementary pass (protocol amendment M1 and the cve-bin-tool database failure of the main campaign).

Same corpus, same pinned tools, and the exact Grype database archive used by the main campaign (imported, checksum
verified). Per image: Syft on the published image -> chain R (R0 with the '-stable' version rule of M1) -> Grype;
cve-bin-tool on the published image (C-A) and without package database (C-B), with its database built from the
NVD API 2.0 once per shard. Outputs: one tar.gz per image and records_followup_shard*.jsonl."""
import glob, hashlib, json, os, random, re, shutil, sqlite3, struct, subprocess, tarfile, time, urllib.request, zlib

SHARD = "__SHARD__"
SHARDS = {"1": ["21.02.7", "22.03.7"], "2": ["23.05.6", "24.10.0"], "3": ["24.10.8", "25.12.6"]}
RELEASES = SHARDS[SHARD]
TARGETS = ["ath79/generic", "lantiq/xrx200", "ramips/mt7621", "ramips/mt76x8", "ipq40xx/generic", "mvebu/cortexa9",
           "mediatek/mt7622", "rockchip/armv8", "bcm27xx/bcm2711", "x86/64"]
PER_TARGET = 3
PINS = {"syft": "v1.57.2", "grype": "v0.122.1", "cve-bin-tool": "3.4"}
GRYPE_DB = ("https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.10_2026-11-23T00:24:20Z_1795415312.tar.zst",
            "3d24f57cd3587e2c73f686decc7ad04b213d1f3575bcf1dd847e42df94560f14")
OUT = "/kaggle/working/followup"
TMP = "/tmp/fw"
BIN = "/tmp/bin"
for d in (OUT, TMP, BIN):
    os.makedirs(d, exist_ok=True)
LOG = open(os.path.join(OUT, "run_followup_shard%s.log" % SHARD), "a")
BASE = "https://downloads.openwrt.org/releases"
UA = {"User-Agent": "fw-sbom-study/0.1"}
ENV = dict(os.environ, PATH=BIN + ":" + os.environ["PATH"], GRYPE_DB_AUTO_UPDATE="false", GRYPE_DB_VALIDATE_AGE="false")


def log(*a):
    s = time.strftime("%H:%M:%S ") + " ".join(str(x) for x in a)
    print(s, flush=True); LOG.write(s + "\n"); LOG.flush()


def sh(cmd, timeout=3600):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout, env=ENV)
        return p.returncode, p.stdout, p.stderr, round(time.time() - t0, 1)
    except subprocess.TimeoutExpired:
        return -9, "", "timeout", round(time.time() - t0, 1)


def get(url, path=None, tries=4):
    for k in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=600) as r:
                data = r.read()
            if path:
                open(path, "wb").write(data)
            return data
        except Exception as e:
            if "404" in str(e):
                raise
            log("retry", url, e); time.sleep(5 * (k + 1))
    raise RuntimeError(url)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def install_release(repo, tag, asset_fmt, sums_fmt, exe):
    v = tag.lstrip("v")
    asset, sums = asset_fmt.format(v=v), sums_fmt.format(v=v)
    url = "https://github.com/%s/releases/download/%s/" % (repo, tag)
    ap = os.path.join(TMP, asset)
    get(url + asset, ap)
    want = [l.split()[0] for l in get(url + sums).decode().splitlines() if l.strip().endswith(asset)]
    assert want and want[0] == sha256(ap), (repo, tag)
    with tarfile.open(ap) as tf:
        m = next(x for x in tf.getmembers() if os.path.basename(x.name) == exe)
        m.name = exe; tf.extract(m, BIN)
    os.chmod(os.path.join(BIN, exe), 0o755)
    log("installed", exe, tag)


def install_tools():
    sh("apt-get -qq update && apt-get -qq install -y squashfs-tools >/dev/null")
    install_release("anchore/syft", PINS["syft"], "syft_{v}_linux_amd64.tar.gz", "syft_{v}_checksums.txt", "syft")
    install_release("anchore/grype", PINS["grype"], "grype_{v}_linux_amd64.tar.gz", "grype_{v}_checksums.txt", "grype")
    info = {}
    db = os.path.join(TMP, "grype_db.tar.zst")
    get(GRYPE_DB[0], db)
    info["grype_db_sha256_ok"] = sha256(db) == GRYPE_DB[1]
    rc, o, e, t = sh("grype db import %s && grype db status -o json" % db, timeout=1800)
    info["grype_db"] = (o or e)[-400:]
    sh("pip install -q cve-bin-tool==%s 2>&1 | tail -1" % PINS["cve-bin-tool"], timeout=1200)
    os.makedirs(os.path.expanduser("~/.cache/cve-bin-tool"), exist_ok=True)
    rc, o, e, t = sh('cve-bin-tool -u now -n api2 --disable-data-source "OSV,GAD,REDHAT,EPSS,CURL,RSD" '
                     '--disable-version-check -f json -o /tmp/cvebin_init.json /tmp/bin', timeout=4 * 3600)
    n = None
    try:
        con = sqlite3.connect(os.path.expanduser("~/.cache/cve-bin-tool/cve.db"))
        n = con.execute("select count(*) from cve_range").fetchone()[0]
    except Exception as ex:
        n = "err: %s" % ex
    info["cvebin_init"] = dict(rc=rc, secs=t, cve_range_rows=n, tail=(e or o)[-400:])
    log("databases", json.dumps(info)[:1200])
    return info


def choose_images():
    picks = []
    for rel in RELEASES:
        for tgt in TARGETS:
            url = "%s/%s/targets/%s/" % (BASE, rel, tgt)
            try:
                prof = json.loads(get(url + "profiles.json"))
            except Exception as e:
                log("no profiles", rel, tgt, e); continue
            cands = []
            for pid, p in sorted(prof["profiles"].items()):
                for im in p.get("images", []):
                    if im.get("filesystem") == "squashfs" and im.get("type") in ("sysupgrade", "combined"):
                        cands.append((pid, im)); break
            for pid, im in random.Random("%s|%s" % (rel, tgt)).sample(cands, min(PER_TARGET, len(cands))):
                picks.append(dict(release=rel, target=tgt, profile=pid, image=im["name"], sha256=im.get("sha256"),
                                  url=url + im["name"]))
    return picks


def valid_superblock(raw, off):
    if off + 96 > len(raw):
        return False
    block_size = struct.unpack_from("<I", raw, off + 12)[0]
    comp, = struct.unpack_from("<H", raw, off + 20)
    major, = struct.unpack_from("<H", raw, off + 28)
    return major == 4 and 1 <= comp <= 6 and 4096 <= block_size <= 1 << 20 and block_size & (block_size - 1) == 0


def extract_rootfs(img, dest):
    raw = open(img, "rb").read()
    offs = [m.start() for m in re.finditer(b"hsqs", raw) if valid_superblock(raw, m.start())][:8]
    best = None
    for off in offs:
        d = dest + "_%d" % off
        sh("unsquashfs -no-xattrs -ignore-errors -f -d %s -o %d %s >/dev/null 2>&1" % (d, off, img), timeout=900)
        if os.path.isdir(os.path.join(d, "etc")):
            n = sum(len(f) for _, _, f in os.walk(d))
            if best is None or n > best[1]:
                if best:
                    shutil.rmtree(best[0], ignore_errors=True)
                best = (d, n, off)
            else:
                shutil.rmtree(d, ignore_errors=True)
        else:
            shutil.rmtree(d, ignore_errors=True)
    if best is None:
        return None
    os.rename(best[0], dest)
    return dest


def control_cpe(root):
    out = {}
    for f in glob.glob(os.path.join(root, "usr/lib/opkg/info", "*.control")):
        m = re.search(r"^CPE-ID:\s*(\S+)", open(f, errors="replace").read(), re.M)
        if m:
            out[os.path.basename(f)[:-8]] = m.group(1)
    return out


def upstream(v):
    v = re.sub(r"-r?\d+$", "", (v or "").strip())
    return re.sub(r"-stable$", "", v)


def cpe23(c22, version):
    parts = c22.replace("cpe:/", "").split(":")
    part, vendor, product = (parts + ["", "", ""])[:3]
    ver = re.sub(r"[^A-Za-z0-9._\-~]", "_", version) or "*"
    return "cpe:2.3:%s:%s:%s:%s:*:*:*:*:*:*:*" % (part, vendor, product, ver)


def variant_R(src, dst, cmap):
    d = json.load(open(src, encoding="utf-8"))
    n = n_cpe = 0
    for a in d.get("artifacts", []):
        if a.get("type") not in ("deb", "apk"):
            continue
        v = upstream(a.get("version", ""))
        a["type"] = "binary"; a["purl"] = ""; a["metadataType"] = ""; a["metadata"] = {}; a["version"] = v
        dec = cmap.get(a.get("name", ""))
        a["cpes"] = [dict(cpe=cpe23(dec, v), source="openwrt-declared")] if dec else []
        n += 1; n_cpe += bool(dec)
    json.dump(d, open(dst, "w", encoding="utf-8"))
    return n, n_cpe


def grype(sbom, out):
    rc, o, e, t = sh("grype sbom:%s -o json --file %s -q" % (sbom, out), timeout=2400)
    try:
        d = json.load(open(out, encoding="utf-8"))
        ms = [dict(pkg=m["artifact"]["name"], ver=m["artifact"]["version"], type=m["artifact"].get("type"),
                   cve=m["vulnerability"]["id"], related=[r.get("id") for r in m.get("relatedVulnerabilities", [])][:3],
                   matcher=(m.get("matchDetails") or [{}])[0].get("matcher"),
                   how=(m.get("matchDetails") or [{}])[0].get("type")) for m in d.get("matches", [])]
        json.dump(ms, open(out, "w"))
        return dict(rc=rc, secs=t, n=len(ms), cves=len({m["cve"] for m in ms}))
    except Exception as ex:
        return dict(rc=rc, secs=t, err=(e or str(ex))[-300:])


def cvebin(root, out_json, out_cdx):
    rc, o, e, t = sh("cve-bin-tool -u never --disable-version-check --report --sbom-output %s --sbom-type cyclonedx "
                     "-f json -o %s %s" % (out_cdx, out_json, root), timeout=3600)
    res = dict(rc=rc, secs=t, err=(e or o)[-300:] if rc not in (0, 1) else "")
    try:
        comps = json.load(open(out_cdx, encoding="utf-8")).get("components", [])
        res["components"] = sorted({"%s %s" % (c.get("name"), c.get("version")) for c in comps})
    except Exception:
        res["components"] = None
    try:
        d = json.load(open(out_json, encoding="utf-8"))
        rows = d if isinstance(d, list) else []
        res["cves"] = sorted({"%s %s %s" % (r.get("product"), r.get("version"), r.get("cve_number")) for r in rows
                              if isinstance(r, dict) and str(r.get("cve_number", "")).startswith("CVE")})
    except Exception:
        res["cves"] = None
    return res


def main():
    info = install_tools()
    fs = glob.glob("/kaggle/input/**/cpe_map.json", recursive=True)
    cpe_maps = json.load(open(fs[0], encoding="utf-8")) if fs else {}
    picks = choose_images()
    log("shard", SHARD, RELEASES, "images", len(picks))
    json.dump(dict(shard=SHARD, pins=PINS, databases=info, picks=picks),
              open(os.path.join(OUT, "followup_shard%s_meta.json" % SHARD), "w"), indent=1)
    recs = open(os.path.join(OUT, "records_followup_shard%s.jsonl" % SHARD), "a")
    for k, p in enumerate(picks):
        tag = "%s_%s_%s" % (p["release"], p["target"].replace("/", "-"), p["profile"])[:100]
        d = os.path.join(TMP, "f_" + tag); os.makedirs(d, exist_ok=True)
        rec = dict(release=p["release"], target=p["target"], profile=p["profile"], tag=tag)
        img = os.path.join(TMP, p["image"]); t0 = time.time()
        try:
            get(p["url"], img)
            if sha256(img) != p["sha256"]:
                raise RuntimeError("sha256 mismatch")
            if img.endswith(".gz"):
                dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                with open(img, "rb") as gi, open(img[:-3], "wb") as go:
                    while not dec.eof:
                        chunk = gi.read(1 << 20)
                        if not chunk:
                            break
                        go.write(dec.decompress(chunk))
                os.remove(img); img = img[:-3]
            root = extract_rootfs(img, os.path.join(TMP, "root"))
            if not root:
                raise RuntimeError("no rootfs")
            cmap = dict(cpe_maps.get(p["release"], {})); cmap.update(control_cpe(root))
            sh("syft scan dir:%s -o syft-json=%s -q" % (root, os.path.join(TMP, "syft_A.json")), timeout=1800)
            rec["R_retyped"] = variant_R(os.path.join(TMP, "syft_A.json"), os.path.join(d, "syft_R.json"), cmap)
            rec["grype_R"] = grype(os.path.join(d, "syft_R.json"), os.path.join(d, "grype_R.json"))
            rec["cvebin_A"] = cvebin(root, os.path.join(d, "cvebin_A.json"), os.path.join(d, "cvebin_A.cdx.json"))
            for rel in ("usr/lib/opkg", "lib/apk", "etc/apk"):
                shutil.rmtree(os.path.join(root, rel), ignore_errors=True)
            rec["cvebin_B"] = cvebin(root, os.path.join(d, "cvebin_B.json"), os.path.join(d, "cvebin_B.cdx.json"))
            shutil.rmtree(root, ignore_errors=True)
        except Exception as ex:
            rec["error"] = repr(ex)[:300]; log("ERROR", tag, ex)
            shutil.rmtree(os.path.join(TMP, "root"), ignore_errors=True)
        finally:
            if os.path.exists(img):
                os.remove(img)
        rec["secs"] = round(time.time() - t0, 1)
        with tarfile.open(os.path.join(OUT, tag + "_followup.tar.gz"), "w:gz") as tf:
            tf.add(d, arcname=tag)
        shutil.rmtree(d, ignore_errors=True)
        recs.write(json.dumps(rec) + "\n"); recs.flush()
        log(k + 1, "/", len(picks), tag, "R", (rec.get("grype_R") or {}).get("cves"),
            "C-A", len((rec.get("cvebin_A") or {}).get("cves") or []), "comp", len((rec.get("cvebin_A") or {}).get("components") or []),
            "C-B", len((rec.get("cvebin_B") or {}).get("cves") or []), rec.get("error", ""), rec["secs"], "s")
    log("done")


main()
