# -*- coding: utf-8 -*-
"""Package metadata of each OpenWrt release at its exact source commit.

For every release: the openwrt tree at tag v<release> and the packages, routing and telephony feeds at the commits
pinned in feeds.conf.default, fetched as sparse partial clones (Makefiles and patches only). From the Makefiles:
PKG_NAME, PKG_VERSION, PKG_CPE_ID, ABI_VERSION and the binary packages built; from patches/: the CVE identifiers
named in file names or contents (backported fixes). Writes meta/meta_<release>.json.
Also downloads the official package indexes (CPE-ID per binary package) for the package architectures of the
corpus targets, for the opkg releases. Writes meta/index_<release>.json."""
import json, os, re, subprocess, sys, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src")
META = os.path.join(HERE, "meta")
os.makedirs(SRC, exist_ok=True); os.makedirs(META, exist_ok=True)
RELEASES = ["21.02.7", "22.03.7", "23.05.6", "24.10.0", "24.10.8", "25.12.6"]
TARGETS = ["ath79/generic", "lantiq/xrx200", "ramips/mt7621", "ramips/mt76x8", "ipq40xx/generic", "mvebu/cortexa9",
           "mediatek/mt7622", "rockchip/armv8", "bcm27xx/bcm2711", "x86/64"]
FEEDS = {"packages": "https://github.com/openwrt/packages.git", "routing": "https://github.com/openwrt/routing.git",
         "telephony": "https://github.com/openwrt/telephony.git"}
UA = {"User-Agent": "fw-sbom-study/0.1"}
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
        return r.read()


def git(args, cwd):
    p = subprocess.run(["git"] + args, cwd=cwd, capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError("git %s: %s" % (" ".join(args), p.stderr[-400:]))
    return p.stdout


def sparse_fetch(url, ref, dest):
    """Partial clone of one commit with only Makefiles and patch files checked out."""
    if os.path.isdir(os.path.join(dest, ".git")):
        return
    os.makedirs(dest, exist_ok=True)
    git(["init", "-q"], dest)
    git(["remote", "add", "origin", url], dest)
    git(["config", "core.longpaths", "true"], dest)
    git(["sparse-checkout", "set", "--no-cone", "Makefile", "**/Makefile", "**/patches/**"], dest)
    git(["fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", ref], dest)
    git(["checkout", "-q", "FETCH_HEAD"], dest)


def make_vars(txt):
    v = {}
    for m in re.finditer(r"^\s*([A-Z_]+)\s*[:?+]?=\s*(.*)$", txt, re.M):
        v.setdefault(m.group(1), m.group(2).strip())
    return v


def expand(s, v, depth=0):
    if depth > 5 or "$(" not in s:
        return s
    return expand(re.sub(r"\$\(([A-Z_]+)\)", lambda m: v.get(m.group(1), m.group(0)), s), v, depth + 1)


def parse_tree(root, repo):
    out = {}
    for dp, dns, fns in os.walk(root):
        if ".git" in dp.split(os.sep):
            continue
        if "Makefile" not in fns:
            continue
        txt = open(os.path.join(dp, "Makefile"), encoding="utf-8", errors="replace").read()
        if "BuildPackage" not in txt and "KernelPackage" not in txt:
            continue
        v = make_vars(txt)
        bins = set()
        for m in re.finditer(r"\$\(call\s+BuildPackage,\s*([^)\s,]+)", txt):
            bins.add(expand(m.group(1), v))
        for m in re.finditer(r"^define\s+Package/([^\s/]+)\s*$", txt, re.M):
            bins.add(expand(m.group(1), v))
        bins = sorted(b for b in bins if "$(" not in b)
        cves = set()
        pdir = os.path.join(dp, "patches")
        if os.path.isdir(pdir):
            for pp, _, pf in os.walk(pdir):
                for f in pf:
                    cves |= {c.upper() for c in CVE.findall(f)}
                    try:
                        cves |= {c.upper() for c in CVE.findall(open(os.path.join(pp, f), encoding="utf-8", errors="replace").read())}
                    except OSError:
                        pass
        rel = os.path.relpath(dp, root).replace(os.sep, "/")
        out["%s:%s" % (repo, rel)] = dict(pkg_name=expand(v.get("PKG_NAME", ""), v), version=expand(v.get("PKG_VERSION", ""), v),
                                          release=expand(v.get("PKG_RELEASE", ""), v), cpe=expand(v.get("PKG_CPE_ID", ""), v),
                                          abi=expand(v.get("ABI_VERSION", ""), v), binaries=bins, backport_cves=sorted(cves))
    return out


def feeds_pins(rel):
    txt = get("https://raw.githubusercontent.com/openwrt/openwrt/v%s/feeds.conf.default" % rel).decode()
    pins = {}
    for line in txt.splitlines():
        m = re.match(r"src-git(?:-full)?\s+(\w+)\s+\S+\^([0-9a-f]{40})", line.strip())
        if m:
            pins[m.group(1)] = m.group(2)
    return pins


def package_indexes(rel):
    """binary package -> {version, cpe, feed} from the official opkg indexes of the corpus architectures."""
    archs = set()
    for t in TARGETS:
        try:
            archs.add(json.loads(get("https://downloads.openwrt.org/releases/%s/targets/%s/profiles.json" % (rel, t)))["arch_packages"])
        except Exception as e:
            print("profiles", rel, t, e)
    idx = {}
    for a in sorted(archs):
        for feed in ("base", "packages", "luci", "routing", "telephony"):
            try:
                txt = get("https://downloads.openwrt.org/releases/%s/packages/%s/%s/Packages" % (rel, a, feed)).decode("utf-8", "replace")
            except Exception as e:
                print("index", rel, a, feed, e); continue
            for block in txt.split("\n\n"):
                f = dict(re.findall(r"^([A-Za-z-]+):\s*(.*)$", block, re.M))
                if "Package" in f:
                    idx.setdefault(f["Package"], dict(version=f.get("Version", ""), cpe=f.get("CPE-ID", ""), feed=feed, archs=[]))
                    idx[f["Package"]]["archs"].append(a)
    return sorted(archs), idx


def main():
    for rel in RELEASES:
        out = os.path.join(META, "meta_%s.json" % rel)
        if not os.path.exists(out):
            pins = feeds_pins(rel)
            print(rel, "pins", pins)
            trees = {}
            d = os.path.join(SRC, rel, "openwrt")
            sparse_fetch("https://github.com/openwrt/openwrt.git", "refs/tags/v%s" % rel, d)
            trees.update(parse_tree(d, "openwrt"))
            for feed, url in FEEDS.items():
                if feed in pins:
                    d = os.path.join(SRC, rel, feed)
                    sparse_fetch(url, pins[feed], d)
                    trees.update(parse_tree(d, feed))
            json.dump(dict(release=rel, pins=pins, sources=trees), open(out, "w"), indent=0)
            print(rel, "sources", len(trees), "with CPE", sum(1 for s in trees.values() if s["cpe"]),
                  "with backport CVEs", sum(1 for s in trees.values() if s["backport_cves"]))
        if not rel.startswith("25."):
            iout = os.path.join(META, "index_%s.json" % rel)
            if not os.path.exists(iout):
                archs, idx = package_indexes(rel)
                json.dump(dict(release=rel, archs=archs, packages=idx), open(iout, "w"), indent=0)
                print(rel, "index archs", archs, "packages", len(idx), "with CPE", sum(1 for p in idx.values() if p["cpe"]))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
