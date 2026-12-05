# -*- coding: utf-8 -*-
"""Main campaign (protocol frozen 2026-11-23, gap/03_protocole_gele.md).

For one shard of releases: choose the corpus images (10 targets x up to 3 profiles per release, fixed seed), verify
and extract each image, read the build-time package database (ground truth), and measure:
  A   Syft on the published image            -> Grype
  A3  A retyped to a generic type, versions without the OpenWrt revision suffix, Syft's own CPEs -> Grype
  R0  A3 with the CPE declared by OpenWrt (cpe_map dataset) in place of Syft's CPEs -> Grype
  B   Syft on the image without its package database (vendor-like) -> Grype
  O   OpenWrt's own SBOM (*.bom.cdx.json, from 23.05.1) -> Grype
  T-A, T-B  Trivy rootfs on both images; C-A, C-B  cve-bin-tool on both images (NVD JSON mirror database)
Tool versions are pinned. Each image's outputs are packed in one tar.gz; records go to records.jsonl."""
import glob, hashlib, io, json, os, random, re, shutil, struct, subprocess, sys, tarfile, time, urllib.request, zlib

SHARD = "__SHARD__"  # replaced per kernel: "1", "2" or "3"
SHARDS = {"1": ["21.02.7", "22.03.7"], "2": ["23.05.6", "24.10.0"], "3": ["24.10.8", "25.12.6"]}
RELEASES = SHARDS[SHARD]
OFFICIAL_FROM_ORAW = {"24.10.8", "25.12.6"}  # condition O taken from the fwsbom-oraw run (note N1)
TARGETS = ["ath79/generic", "lantiq/xrx200", "ramips/mt7621", "ramips/mt76x8", "ipq40xx/generic", "mvebu/cortexa9",
           "mediatek/mt7622", "rockchip/armv8", "bcm27xx/bcm2711", "x86/64"]
PER_TARGET = 3
PINS = {"syft": "v1.57.2", "grype": "v0.122.1", "trivy": "v0.76.2", "cve-bin-tool": "3.4"}
GRYPE_DB = ("https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.10_2026-11-23T00:24:20Z_1795415312.tar.zst",
            "3d24f57cd3587e2c73f686decc7ad04b213d1f3575bcf1dd847e42df94560f14")
OUT = "/kaggle/working/main"
TMP = "/tmp/fw"
BIN = "/tmp/bin"
for d in (OUT, TMP, BIN):
    os.makedirs(d, exist_ok=True)
LOG = open(os.path.join(OUT, "run_shard%s.log" % SHARD), "a")
BASE = "https://downloads.openwrt.org/releases"
UA = {"User-Agent": "fw-sbom-study/0.1"}
ENV = dict(os.environ, PATH=BIN + ":" + os.environ["PATH"], GRYPE_DB_AUTO_UPDATE="false", GRYPE_DB_VALIDATE_AGE="false")


def log(*a):
    s = time.strftime("%H:%M:%S ") + " ".join(str(x) for x in a)
    print(s, flush=True)
    LOG.write(s + "\n"); LOG.flush()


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
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=300) as r:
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


# ------------------------------------------------------------------ tools (pinned, checksums verified)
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
    log("installed", exe, tag, "sha256 ok")


def install_tools():
    sh("apt-get -qq update && apt-get -qq install -y squashfs-tools >/dev/null")
    install_release("anchore/syft", PINS["syft"], "syft_{v}_linux_amd64.tar.gz", "syft_{v}_checksums.txt", "syft")
    install_release("anchore/grype", PINS["grype"], "grype_{v}_linux_amd64.tar.gz", "grype_{v}_checksums.txt", "grype")
    install_release("aquasecurity/trivy", PINS["trivy"], "trivy_{v}_Linux-64bit.tar.gz", "trivy_{v}_checksums.txt", "trivy")
    rc, o, e, t = sh("pip install -q cve-bin-tool==%s 2>&1 | tail -1" % PINS["cve-bin-tool"], timeout=1200)
    info = {}
    # the pinned database archive is imported and checksum-verified (note N4: shard 3 first ran on a newer archive)
    db = os.path.join(TMP, "grype_db.tar.zst")
    get(GRYPE_DB[0], db)
    info["grype_db_sha256_ok"] = sha256(db) == GRYPE_DB[1]
    assert info["grype_db_sha256_ok"], "Grype database archive checksum mismatch"
    rc, o, e, t = sh("grype db import %s && grype db status -o json" % db, timeout=1800)
    info["grype_db"] = (o or e).strip()[-600:]
    rc, o, e, t = sh("trivy image --download-db-only -q; trivy version -f json", timeout=1800)
    info["trivy_db"] = o.strip()[-600:]
    os.makedirs(os.path.expanduser("~/.cache/cve-bin-tool"), exist_ok=True)
    rc, o, e, t = sh('cve-bin-tool -u now -n json-mirror --disable-data-source "OSV,GAD,REDHAT,EPSS" '
                     '--disable-version-check -f json -o /tmp/cvebin_init.json /tmp/bin', timeout=7200)
    info["cvebin_init"] = dict(rc=rc, secs=t, tail=(e or o)[-500:])
    log("databases", json.dumps(info)[:1500])
    return info


# ------------------------------------------------------------------ corpus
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
            rnd = random.Random("%s|%s" % (rel, tgt))
            chosen = rnd.sample(cands, min(PER_TARGET, len(cands)))
            for pid, im in chosen:
                picks.append(dict(release=rel, target=tgt, profile=pid, image=im["name"], sha256=im.get("sha256"),
                                  url=url + im["name"], arch=prof.get("arch_packages"),
                                  base=url + "openwrt-%s-%s" % (rel, tgt.replace("/", "-"))))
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
        return None, None
    os.rename(best[0], dest)
    return dest, best[2]


def ground_truth(root):
    pk, cpe = {}, {}
    st = os.path.join(root, "usr/lib/opkg/status")
    apkdb = os.path.join(root, "lib/apk/db/installed")
    if os.path.exists(st):
        cur = None
        for line in open(st, errors="replace"):
            if line.startswith("Package:"):
                cur = line.split(":", 1)[1].strip()
            elif line.startswith("Version:") and cur:
                pk[cur] = line.split(":", 1)[1].strip()
        info = os.path.join(root, "usr/lib/opkg/info")
        for f in glob.glob(os.path.join(info, "*.control")):
            m = re.search(r"^CPE-ID:\s*(\S+)", open(f, errors="replace").read(), re.M)
            if m:
                cpe[os.path.basename(f)[:-8]] = m.group(1)
        return "opkg", pk, cpe
    if os.path.exists(apkdb):
        cur = None
        for line in open(apkdb, errors="replace"):
            if line.startswith("P:"):
                cur = line[2:].strip()
            elif line.startswith("V:") and cur:
                pk[cur] = line[2:].strip()
        return "apk", pk, cpe
    return "unknown", pk, cpe


def file_owner(root):
    own = {}
    info = os.path.join(root, "usr/lib/opkg/info")
    if os.path.isdir(info):
        for fn in os.listdir(info):
            if fn.endswith(".list"):
                for line in open(os.path.join(info, fn), errors="replace"):
                    own[line.strip()] = fn[:-5]
    apkdb = os.path.join(root, "lib/apk/db/installed")
    if os.path.exists(apkdb):
        pkg = folder = None
        for line in open(apkdb, errors="replace"):
            if line.startswith("P:"):
                pkg = line[2:].strip()
            elif line.startswith("F:"):
                folder = line[2:].strip()
            elif line.startswith("R:") and pkg:
                own["/" + (folder + "/" if folder else "") + line[2:].strip()] = pkg
    return own


# ------------------------------------------------------------------ SBOM variants and scanners
def upstream(v):
    return re.sub(r"-r?\d+$", "", (v or "").strip())


def cpe23(c22, version):
    """cpe:/a:vendor:product[:version] (CPE 2.2 URI) -> CPE 2.3 formatted string with the given version."""
    parts = c22.replace("cpe:/", "").split(":")
    part, vendor, product = (parts + ["", "", ""])[:3]
    ver = re.sub(r"[^A-Za-z0-9._\-~]", "_", version) or "*"
    return "cpe:2.3:%s:%s:%s:%s:*:*:*:*:*:*:*" % (part, vendor, product, ver)


def variant(src, dst, mode, cpe_map):
    """mode A3: generic type + upstream version + Syft CPEs with that version; R0: same with OpenWrt's declared CPE
    (packages without a declared CPE keep no CPE)."""
    d = json.load(open(src, encoding="utf-8"))
    n = n_cpe = 0
    for a in d.get("artifacts", []):
        if a.get("type") not in ("deb", "apk"):
            continue
        v0 = a.get("version", ""); v = upstream(v0)
        a["type"] = "binary"; a["purl"] = ""; a["metadataType"] = ""; a["metadata"] = {}; a["version"] = v
        if mode == "A3":
            for c in a.get("cpes", []):
                if isinstance(c, dict) and c.get("cpe"):
                    c["cpe"] = c["cpe"].replace(":" + v0 + ":", ":" + v + ":")
        else:
            name = a.get("name", "")
            # kernel packages keep no CPE: kernel CVEs lie outside the oracle, and from 24.10.8 every kernel module
            # declares the kernel CPE, which makes one Grype run last about 25 minutes per image (protocol note N1)
            dec = None if (name == "kernel" or name.startswith("kmod-")) else cpe_map.get(name)
            a["cpes"] = [dict(cpe=cpe23(dec, v), source="openwrt-declared")] if dec else []
            n_cpe += bool(dec)
        n += 1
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


def syft(root, out):
    rc, o, e, t = sh("syft scan dir:%s -o syft-json=%s -q" % (root, out), timeout=1800)
    return dict(rc=rc, secs=t, err=e[-200:])


def trivy(root, out):
    rc, o, e, t = sh("trivy rootfs --skip-db-update --scanners vuln --format cyclonedx --output %s %s" % (out, root), timeout=2400)
    try:
        d = json.load(open(out, encoding="utf-8"))
        return dict(rc=rc, secs=t, components=len([c for c in d.get("components", []) if c.get("type") != "operating-system"]),
                    vulns=len(d.get("vulnerabilities", [])), warn=[l[-160:] for l in e.splitlines() if "WARN" in l][:3])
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


def strip_package_db(root):
    for rel in ("usr/lib/opkg", "lib/apk", "etc/apk"):
        shutil.rmtree(os.path.join(root, rel), ignore_errors=True)


def load_cpe_map():
    fs = glob.glob("/kaggle/input/**/cpe_map.json", recursive=True)
    if not fs:
        log("NO cpe_map.json: R0 will have no declared CPE"); return {}
    return json.load(open(fs[0], encoding="utf-8"))


# ------------------------------------------------------------------ main
def main():
    info = install_tools()
    cpe_maps = load_cpe_map()
    picks = choose_images()
    log("shard", SHARD, RELEASES, "images", len(picks))
    json.dump(dict(shard=SHARD, pins=PINS, databases=info, picks=picks), open(os.path.join(OUT, "shard%s_meta.json" % SHARD), "w"), indent=1)
    recs = open(os.path.join(OUT, "records_shard%s.jsonl" % SHARD), "a")
    official = {}
    for k, p in enumerate(picks):
        tag = "%s_%s_%s" % (p["release"], p["target"].replace("/", "-"), p["profile"])[:100]
        d = os.path.join(TMP, "o_" + tag); os.makedirs(d, exist_ok=True)
        rec = dict(p, tag=tag)
        img = os.path.join(TMP, p["image"])
        t0 = time.time()
        try:
            get(p["url"], img)
            rec["sha256_ok"] = sha256(img) == p["sha256"]
            if not rec["sha256_ok"]:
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
            root, off = extract_rootfs(img, os.path.join(TMP, "root"))
            if not root:
                raise RuntimeError("no rootfs")
            db, gt, gt_cpe = ground_truth(root)
            rec.update(pkg_db=db, n_gt=len(gt), n_gt_cpe_control=len(gt_cpe))
            json.dump(dict(packages=gt, control_cpe=gt_cpe), open(os.path.join(d, "groundtruth.json"), "w"))
            owner = file_owner(root)
            cmap = dict(cpe_maps.get(p["release"], {}))
            cmap.update(gt_cpe)  # CPE-ID written in the image's own control files takes precedence
            # condition A and its variants
            rec["syft_A"] = syft(root, os.path.join(d, "syft_A.json"))
            rec["grype_A"] = grype(os.path.join(d, "syft_A.json"), os.path.join(d, "grype_A.json"))
            rec["A3_retyped"] = variant(os.path.join(d, "syft_A.json"), os.path.join(TMP, "a3.json"), "A3", cmap)
            rec["grype_A3"] = grype(os.path.join(TMP, "a3.json"), os.path.join(d, "grype_A3.json"))
            rec["R0_retyped"] = variant(os.path.join(d, "syft_A.json"), os.path.join(d, "syft_R0.json"), "R0", cmap)
            rec["grype_R0"] = grype(os.path.join(d, "syft_R0.json"), os.path.join(d, "grype_R0.json"))
            rec["trivy_A"] = trivy(root, os.path.join(d, "trivy_A.cdx.json"))
            rec["cvebin_A"] = cvebin(root, os.path.join(d, "cvebin_A.json"), os.path.join(d, "cvebin_A.cdx.json"))
            # condition B: no package database
            strip_package_db(root)
            rec["syft_B"] = syft(root, os.path.join(d, "syft_B.json"))
            try:
                sb = json.load(open(os.path.join(d, "syft_B.json"), encoding="utf-8"))
                hit = {owner.get(l.get("path")) for a in sb.get("artifacts", []) for l in a.get("locations", [])} - {None}
                rec["syft_B_owned"] = sorted(hit & set(gt))
            except Exception as ex:
                rec["syft_B_owned"] = None
            rec["grype_B"] = grype(os.path.join(d, "syft_B.json"), os.path.join(d, "grype_B.json"))
            rec["trivy_B"] = trivy(root, os.path.join(d, "trivy_B.cdx.json"))
            rec["cvebin_B"] = cvebin(root, os.path.join(d, "cvebin_B.json"), os.path.join(d, "cvebin_B.cdx.json"))
            # condition O: OpenWrt's own SBOM for the target (once per release and target)
            key = (p["release"], p["target"])
            if key not in official and p["release"] in OFFICIAL_FROM_ORAW:
                # scanned by the fwsbom-oraw kernel with the same Grype, database and CPE 2.3 conversion (note N1)
                official[key] = dict(present=True, source="fwsbom-oraw")
            if key not in official:
                f = os.path.join(TMP, "bom.cdx.json")
                try:
                    get(p["base"] + ".bom.cdx.json", f)
                    bom = json.load(open(f, encoding="utf-8"))
                    for c in bom.get("components", []):  # CPE 2.2 URI -> 2.3 with the component version
                        if c.get("cpe", "").startswith("cpe:/"):
                            c["cpe"] = cpe23(c["cpe"], c.get("version", ""))
                    json.dump(bom, open(f, "w"))
                    shutil.copy(f, os.path.join(d, "official_bom.cdx.json"))
                    official[key] = dict(present=True, grype=grype(f, os.path.join(d, "grype_O.json")),
                                         components=len(bom.get("components", [])))
                except Exception as ex:
                    official[key] = dict(present=False, err=str(ex)[:200])
            rec["official"] = official[key]
            shutil.rmtree(root, ignore_errors=True)
        except Exception as ex:
            rec["error"] = repr(ex)[:300]; log("ERROR", tag, ex)
            shutil.rmtree(os.path.join(TMP, "root"), ignore_errors=True)
        finally:
            if os.path.exists(img):
                os.remove(img)
        rec["secs"] = round(time.time() - t0, 1)
        with tarfile.open(os.path.join(OUT, tag + ".tar.gz"), "w:gz") as tf:
            tf.add(d, arcname=tag)
        shutil.rmtree(d, ignore_errors=True)
        recs.write(json.dumps(rec) + "\n"); recs.flush()
        log(k + 1, "/", len(picks), tag, rec.get("pkg_db"), rec.get("n_gt"), "A", (rec.get("grype_A") or {}).get("cves"),
            "A3", (rec.get("grype_A3") or {}).get("cves"), "R0", (rec.get("grype_R0") or {}).get("cves"),
            "B", (rec.get("grype_B") or {}).get("cves"), "O", ((rec.get("official") or {}).get("grype") or {}).get("cves"),
            "trivy", (rec.get("trivy_A") or {}).get("components"), "cvebin", len((rec.get("cvebin_A") or {}).get("cves") or []),
            rec.get("error", ""), rec["secs"], "s")
    log("done")


main()
