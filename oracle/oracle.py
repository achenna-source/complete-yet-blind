# -*- coding: utf-8 -*-
"""Vulnerability oracle (protocol section 4).

vulnerable(vendor, product, version) -> set of CVE ids whose NVD configurations mark that version of the product as
vulnerable (exact version, or within versionStart*/versionEnd* bounds; platform AND-nodes are ignored).
oracle_for_image(...) applies it to the ground-truth packages that have a CPE declared by OpenWrt and a comparable
upstream version, and removes the CVEs fixed by backported patches in the package source at the release commit."""
import json, os, re
from functools import lru_cache

HERE = os.path.dirname(os.path.abspath(__file__))
NVD = os.path.join(HERE, "nvd")
PRE = {"alpha": 0, "a": 0, "beta": 1, "b": 1, "pre": 2, "rc": 3}


def upstream(v):
    """OpenWrt version to upstream version: drop the revision suffix (-N or -rN), then an upstream release-channel
    suffix that NVD version strings never carry (wolfSSL 5.5.3-stable -> 5.5.3)."""
    v = re.sub(r"-r?\d+$", "", (v or "").strip())
    return re.sub(r"-stable$", "", v)


def is_snapshot(v):
    """Git snapshot versions (2024.09.15~5ace39b0, 2023-02-28-bfe882d5) cannot be compared with NVD ranges."""
    return bool(re.search(r"(^|\D)20\d\d[-.]\d\d[-.]\d\d", v) or re.search(r"~[0-9a-f]{7,}", v) or re.search(r"-[0-9a-f]{8,}$", v))


def vkey(v):
    """Tolerant version key: numbers compare numerically; letters glued to a number are post-releases (1.1.1w > 1.1.1);
    alpha/beta/pre/rc are pre-releases (1.0rc1 < 1.0)."""
    out = []
    for num, word in re.findall(r"(\d+)|([a-z]+)", (v or "").lower()):
        if num:
            out.append((2, int(num), ""))
        elif word in PRE:
            out.append((0, PRE[word], ""))
        else:
            out.append((3, 0, word))
    return out


def vcmp(a, b):
    ka, kb = vkey(a), vkey(b)
    n = max(len(ka), len(kb))
    ka += [(1, 0, "")] * (n - len(ka)); kb += [(1, 0, "")] * (n - len(kb))
    return (ka > kb) - (ka < kb)


@lru_cache(maxsize=None)
def nvd(vendor, product):
    p = os.path.join(NVD, "%s__%s.json" % (vendor, product))
    if not os.path.exists(p):
        return None
    return json.load(open(p, encoding="utf-8"))["cves"]


def in_match(m, version):
    if not m.get("vulnerable", True):
        return False
    parts = m["criteria"].split(":")
    cver = parts[5] if len(parts) > 5 else "*"
    if cver not in ("*", "-"):
        upd = parts[6] if len(parts) > 6 else "*"
        full = cver + ("" if upd in ("*", "-") else upd)
        return vcmp(version, cver) == 0 or vcmp(version, full) == 0
    if cver == "-":
        return False
    bounds = [("versionStartIncluding", lambda c: c >= 0), ("versionStartExcluding", lambda c: c > 0),
              ("versionEndIncluding", lambda c: c <= 0), ("versionEndExcluding", lambda c: c < 0)]
    has = False
    for key, ok in bounds:
        if m.get(key):
            has = True
            if not ok(vcmp(version, m[key])):
                return False
    return has  # a bare "*" with no bounds would match every version: not used as evidence


CVE5 = os.path.join(HERE, "cve5")
ALIASES = {"mbed_tls": ["mbedtls"], "dropbear_ssh": ["dropbear"], "dropbear_ssh_server": ["dropbear"],
           "point-to-point_protocol": ["ppp"], "grub2": ["grub2", "grub"], "json-c": ["jsonc"], "util-linux": ["utillinux"],
           "f2fs-tools": ["f2fstools"], "android_debug_bridge": ["adb"]}


def _n(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


@lru_cache(maxsize=None)
def cve5(cid):
    p = os.path.join(CVE5, cid + ".json")
    if not os.path.exists(p):
        return None
    return json.load(open(p, encoding="utf-8"))


def _product_match(entry, product):
    """Exact product name (case and punctuation ignored) or a declared alias; vendors are not compared, since CNAs
    name the same project differently (thekelleys/dnsmasq, arm/Mbed). Substring matching was removed after review."""
    names = {_n(product)} | {_n(a) for a in ALIASES.get(product, [])}
    cp = _n(entry.get("product"))
    if not cp or cp in ("na", "unknown"):
        return False
    return cp in names


_V = r"v?([0-9][0-9A-Za-z.\-_+~]*)"


def text_range(s):
    """Ranges that some CNA records write as text in the 'version' field (protocol note N2). Returns
    (lo, lo_inclusive, hi, hi_inclusive) for a single comparison or range, or None (multi-branch prose such as
    'before 1.3.22, before 2.1.10, and before 2.7.0' is ambiguous and ignored)."""
    if os.environ.get("ORACLE_NO_N2") == "1":  # sensitivity run: the parser before note N2
        return None
    t = re.sub(r"(?i)^all\s+(?:[\w\-]+\s+)?versions?\s*", "", (s or "").strip()).strip()
    if t.lower().count("before") > 1 or t.count("<") > 1:
        return None
    m = re.fullmatch(r"(>=|>)\s*%s\s*,?\s*(<=|<)\s*%s" % (_V, _V), t)
    if m:
        return m.group(2), m.group(1) == ">=", m.group(4), m.group(3) == "<="
    m = re.fullmatch(r"(<=|<)\s*%s" % _V, t)
    if m:
        return None, True, m.group(2), m.group(1) == "<="
    m = re.fullmatch(r"(?i)(?:versions?\s+)?(?:before|prior to)\s+%s" % _V, t)
    if m:
        return None, True, m.group(1), False
    m = re.fullmatch(r"(?i)up to(?: and including)?\s+%s" % _V, t)
    if m:
        return None, True, m.group(1), True
    m = re.fullmatch(r"(?i)%s\s+(?:through|to)\s+%s" % (_V, _V), t)
    if m:
        return m.group(1), True, m.group(2), True
    return None


def _in_cna_range(entry, version):
    """CVE JSON 5 'versions' semantics: affected ranges [version, lessThan) or [version, lessThanOrEqual], exact
    affected versions, and unaffected entries that override; git and other non-comparable types are ignored."""
    hit = None
    for v in entry.get("versions") or []:
        bounds = [x for x in (v.get("version"), v.get("lessThan"), v.get("lessThanOrEqual")) if x]
        if any(re.fullmatch(r"[0-9a-f]{7,40}", x) and not re.fullmatch(r"[0-9.]+", x) for x in bounds):
            continue  # commit hashes are not comparable with release versions ('git' labels on numeric bounds are kept)
        start = v.get("version") or "0"
        if start in ("n/a", "unspecified", "*"):
            start = "0"
        tr = None if (v.get("lessThan") or v.get("lessThanOrEqual")) else text_range(start)
        if v.get("lessThan") or v.get("lessThanOrEqual"):
            end = v.get("lessThan") or v.get("lessThanOrEqual")
            if end in ("*", "n/a", "unspecified"):
                continue
            ok = vcmp(version, start) >= 0 and (vcmp(version, end) < 0 if v.get("lessThan") else vcmp(version, end) <= 0)
        elif tr:
            lo, lo_inc, hi, hi_inc = tr
            ok = (lo is None or (vcmp(version, lo) >= 0 if lo_inc else vcmp(version, lo) > 0)) and \
                 (hi is None or (vcmp(version, hi) <= 0 if hi_inc else vcmp(version, hi) < 0))
        else:
            ok = start != "0" and vcmp(version, start) == 0
        if ok:
            if v.get("status") == "unaffected":
                return False
            if v.get("status") == "affected":
                hit = True
    return bool(hit)


def cna_affected(cid, product, version):
    rec = cve5(cid)
    if not rec or rec.get("state") == "REJECTED":
        return False
    for entry in (rec.get("cna") or []) + (rec.get("adp") or []):
        if _product_match(entry, product) and _in_cna_range(entry, version):
            return True
    return False


def vulnerable(vendor, product, version, extra=(), with_source=False):
    """CVEs whose NVD configuration or CNA/ADP 'affected' data marks this version of the product as vulnerable
    (protocol amendment M3). Candidates: the NVD snapshot of the product plus `extra` (CVEs reported on the package)."""
    cves = nvd(vendor, product)
    if cves is None:
        return None
    by_nvd = {c["id"] for c in cves if any(in_match(m, version) for m in c["matches"])}
    cands = {c["id"] for c in cves} | set(extra)
    by_cna = {cid for cid in cands if cna_affected(cid, product, version)}
    if with_source:
        snapshot = {c["id"] for c in cves}
        return by_nvd | by_cna, dict(nvd_only=len(by_nvd - by_cna), cna_only=len(by_cna - by_nvd), both=len(by_nvd & by_cna)), \
            sorted(by_cna - by_nvd), sorted(by_cna - snapshot)
    return by_nvd | by_cna


def cpe_parts(c22):
    p = c22.replace("cpe:/", "").replace("cpe:2.3:", "").split(":")
    return (p + ["", "", ""])[:3]


def oracle_for_image(gt, cpe_of, backports_of, extra_of=lambda name: ()):
    """gt: {package: OpenWrt version}; cpe_of(name) -> declared CPE 2.2 or None; backports_of(name) -> set of CVE ids;
    extra_of(name) -> CVEs reported on the package by any measured chain (candidates checked against CNA data).
    Returns per-package oracle sets and the exclusion counts required by the protocol."""
    res, excl = {}, dict(kernel=0, no_cpe=0, snapshot=0, no_nvd=0)
    for name, ver in gt.items():
        if name == "kernel" or name.startswith("kmod-"):
            excl["kernel"] += 1; continue
        c = cpe_of(name)
        if not c:
            excl["no_cpe"] += 1; continue
        up = upstream(ver)
        if is_snapshot(up):
            excl["snapshot"] += 1; continue
        part, vendor, product = cpe_parts(c)
        got = vulnerable(vendor, product, up, extra_of(name), with_source=True)
        if got is None:
            excl["no_nvd"] += 1; continue
        v, src, cna_only, via_chain = got
        bp = backports_of(name) or set()
        res[name] = dict(cpe="%s:%s" % (vendor, product), version=up, vulnerable=sorted(v), backported=sorted(v & bp),
                         oracle=sorted(v - bp), source=src, cna_only=sorted(set(cna_only) - bp),
                         via_chain=sorted(set(via_chain) - bp))  # candidates that only a measured chain supplied
    return res, excl


if __name__ == "__main__":
    tests = [("1.1.1w", "1.1.1", 1), ("1.0rc1", "1.0", -1), ("2.85", "2.86", -1), ("1.36.1", "1.36.1", 0),
             ("3.0.15", "3.0.9", 1), ("7.88.1", "7.88.1", 0), ("2.4.1", "2.4", 1)]
    for a, b, want in tests:
        assert vcmp(a, b) == want, (a, b, vcmp(a, b), want)
    tr = [("< 2.41.4", (None, True, "2.41.4", False)), (">= 2.39, < 2.41.5", ("2.39", True, "2.41.5", False)),
          (">= 2.17, <= 2.41.6", ("2.17", True, "2.41.6", True)), ("before 2.81", (None, True, "2.81", False)),
          ("All grub2 versions before 2.06", (None, True, "2.06", False)), ("up to and including 2.78", (None, True, "2.78", True)),
          ("1.0.2 through 1.0.2h", ("1.0.2", True, "1.0.2h", True)), ("<3.12.2", (None, True, "3.12.2", False)),
          ("ARM mbed TLS before 1.3.22, before 2.1.10, and before 2.7.0", None), ("2.4.1", None)]
    for s, want in tr:
        assert text_range(s) == want, (s, text_range(s), want)
    assert _in_cna_range({"versions": [{"version": "< 2.41.4", "status": "affected"}]}, "2.37.4")
    assert not _in_cna_range({"versions": [{"version": ">= 2.39, < 2.41.5", "status": "affected"}]}, "2.37.4")
    print("version comparison tests passed")
