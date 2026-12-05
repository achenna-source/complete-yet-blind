# -*- coding: utf-8 -*-
"""Analysis of the main campaign (protocol gap/03_protocole_gele.md).

Inputs: kaggle_out/<shard>/main/*.tar.gz and records_shard*.jsonl, oracle/meta, oracle/dataset/cpe_map.json, oracle/nvd.
Outputs: analysis/out/per_image.csv, per_release.json (means and cluster-bootstrap 95% intervals), hypotheses.json,
false_alarms.csv, oracle_by_package.csv, oracle_entries.csv and oracle_provenance.json."""
import csv, glob, json, os, random, re, sys, tarfile
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "oracle"))
import oracle as O  # noqa: E402

OUT = os.path.join(HERE, "out"); os.makedirs(OUT, exist_ok=True)
CPE_MAP = json.load(open(os.path.join(ROOT, "oracle", "dataset", "cpe_map.json"), encoding="utf-8"))
CHAINS = ["A", "A3", "R0", "B", "O"]
CHAINS_ALL = ("A", "A3", "R0", "R", "B", "O", "O-raw", "C-A", "C-B")
FA_CLASSES = ("kernel", "backported", "version_out_of_range", "unverifiable_package", "unconfirmed_nvd")
RELEASE_ORDER = ["21.02.7", "22.03.7", "23.05.6", "24.10.0", "24.10.8", "25.12.6"]


def backport_lookup(rel):
    """binary package -> CVEs named in the patches of its source package at the release commit."""
    meta = json.load(open(os.path.join(ROOT, "oracle", "meta", "meta_%s.json" % rel), encoding="utf-8"))["sources"]
    b2 = {}
    for s in meta.values():
        for b in s["binaries"]:
            for name in ({b, b + s["abi"]} if s["abi"] and not s["abi"].startswith("$") else {b}):
                if s["backport_cves"] or name not in b2:
                    b2[name] = set(s["backport_cves"])
    def look(name):
        if name in b2:
            return b2[name]
        base = re.sub(r"[-_.]?\d{6,8}$", "", name)
        base = re.sub(r"(?<=[a-z])\d+(\.\d+)*$", "", base)
        return b2.get(base, set())
    return look


def load_images():
    recs = []
    for f in glob.glob(os.path.join(ROOT, "kaggle_out", "*", "main", "records_shard*.jsonl")):
        for line in open(f, encoding="utf-8"):
            recs.append(json.loads(line))
    return recs


def tar_json(tag, member):
    for f in glob.glob(os.path.join(ROOT, "kaggle_out", "*", "main", tag + ".tar.gz")):
        with tarfile.open(f) as tf:
            try:
                return json.load(tf.extractfile("%s/%s" % (tag, member)))
            except (KeyError, ValueError):  # missing member, or an empty file left by a failed tool run
                BAD_FILES.append((tag, member))
                return None
    return None


def load_followup():
    out = {}
    for f in glob.glob(os.path.join(ROOT, "kaggle_out", "*", "followup", "records_followup_shard*.jsonl")):
        for line in open(f, encoding="utf-8"):
            r = json.loads(line)
            out[r["tag"]] = r
    # cve-bin-tool pass (note N3): its results replace the empty cve-bin-tool fields of the follow-up
    for f in glob.glob(os.path.join(ROOT, "kaggle_out", "*", "cvebin", "records_cvebin_shard*.jsonl")):
        for line in open(f, encoding="utf-8"):
            r = json.loads(line)
            if r.get("error"):
                continue
            tgt = out.setdefault(r["tag"], dict(tag=r["tag"]))
            for side in ("A", "B"):
                if r.get("cvebin_" + side) is not None:
                    tgt["cvebin_" + side] = r["cvebin_" + side]
            tgt["cvebin_pass"] = True
    return out


def fu_json(tag, member):
    for f in glob.glob(os.path.join(ROOT, "kaggle_out", "*", "followup", tag + "_followup.tar.gz")):
        with tarfile.open(f) as tf:
            try:
                return json.load(tf.extractfile("%s/%s" % (tag, member)))
            except (KeyError, ValueError):  # missing member, or an empty file left by a failed tool run
                BAD_FILES.append((tag, member))
                return None
    return None


def is_kernel(name):
    n = (name or "").lower()
    return n in ("kernel", "linux", "linux-kernel") or n.startswith("kmod-")


_ORAW = {}
BAD_FILES = []
PROV = {}
ENT = {}


def oraw_matches(rel, target):
    """Grype matches on OpenWrt's own SBOM exactly as published (CPE 2.2 URIs), from the fwsbom-oraw kernel."""
    key = (rel, target)
    if key not in _ORAW:
        fc = os.path.join(ROOT, "kaggle_out", "oraw", "compact", "%s_%s.json" % (rel, target.replace("/", "-")))
        if os.path.exists(fc):  # written by compact_oraw.py from oraw_results.json (kernel modules folded)
            _ORAW[key] = json.load(open(fc, encoding="utf-8"))
            return _ORAW[key]
        f = os.path.join(ROOT, "kaggle_out", "oraw", "oraw", "%s_%s.bom.cdx.json.grype.json" % (rel, target.replace("/", "-")))
        try:
            d = json.load(open(f, encoding="utf-8"))
            _ORAW[key] = [dict(pkg=m["artifact"]["name"], ver=m["artifact"]["version"], cve=m["vulnerability"]["id"],
                               related=[x.get("id") for x in m.get("relatedVulnerabilities", [])][:3]) for m in d.get("matches", [])]
        except Exception:
            _ORAW[key] = None
    return _ORAW[key]


def compliance_syft(sa):
    """Presence of minimum elements in a Syft SBOM, over the packages of the distribution (deb or apk)."""
    arts = [a for a in (sa or {}).get("artifacts", []) if a.get("type") in ("deb", "apk")]
    n = max(1, len(arts))
    deps = {r["parent"] for r in (sa or {}).get("artifactRelationships", []) if r.get("type") == "dependency-of"} | \
           {r["child"] for r in (sa or {}).get("artifactRelationships", []) if r.get("type") == "dependency-of"}
    return dict(name=1.0, version=sum(bool(a.get("version")) for a in arts) / n,
                purl=sum(bool(a.get("purl")) for a in arts) / n, cpe=sum(bool(a.get("cpes")) for a in arts) / n,
                licence=sum(bool(a.get("licenses")) for a in arts) / n,
                supplier=sum(bool((a.get("metadata") or {}).get("maintainer")) for a in arts) / n,
                dependencies=sum(a["id"] in deps for a in arts) / n, hash_sha512=0.0)


def cves_of(matches):
    """CVE identifiers of a Grype match list (the match id, or its related CVE ids when the id is a GHSA)."""
    out = defaultdict(set)
    for m in matches or []:
        ids = [m["cve"]] if m["cve"].startswith("CVE-") else [r for r in m.get("related", []) if r and r.startswith("CVE-")]
        for c in ids:
            out[c].add(m["pkg"])
    return out


def norm(n):
    n = n.lower()
    return n


def identity(syft):
    arts = (syft or {}).get("artifacts", [])
    pk = [a for a in arts if a.get("type") in ("deb", "apk")]
    keys = [(a["name"], a["version"]) for a in pk]
    cp = lambda a: [c.get("cpe") if isinstance(c, dict) else c for c in a.get("cpes", [])]
    return dict(n_artifacts=len(arts), n_pkg=len(pk),
                purl=sum(bool(a.get("purl")) for a in pk) / max(1, len(pk)),
                dup=(len(keys) - len(set(keys))) / max(1, len(pk)),
                cpe_suffix=sum(any(re.search(r":[^:]*-r?\d+:", c or "") for c in cp(a)) for a in pk) / max(1, len(pk)),
                kmod_unknown=sum(a.get("type") == "linux-kernel-module" and a.get("version") in ("", "UNKNOWN") for a in arts))


def main():
    recs = load_images()
    fu = load_followup()
    rows, fa_rows, audit_pool, oracle_rows = [], [], [], []
    bp_cache = {}
    for r in recs:
        if r.get("error") or not r.get("n_gt"):
            rows.append(dict(release=r["release"], target=r["target"], profile=r["profile"], error=r.get("error", "no data")))
            continue
        rel, tag = r["release"], r["tag"]
        gtj = tar_json(tag, "groundtruth.json") or {}
        gt, ctrl = gtj.get("packages", {}), gtj.get("control_cpe", {})
        if rel not in bp_cache:
            bp_cache[rel] = backport_lookup(rel)
        cpe_of = lambda n: ctrl.get(n) or CPE_MAP.get(rel, {}).get(n)
        # detection per chain (loaded first: the CVEs reported on a package by any chain are oracle candidates)
        chains = {c: tar_json(tag, "grype_%s.json" % c) for c in ("A", "A3", "R0", "B")}
        if (r.get("official") or {}).get("present"):
            chains["O"] = tar_json(tag, "grype_O.json")
            if chains["O"] is None:  # the official SBOM was scanned once per release and target
                chains["O"] = next((tar_json(x["tag"], "grype_O.json") for x in recs if x.get("release") == rel and
                                    x.get("target") == r["target"] and tar_json(x["tag"], "grype_O.json") is not None), None)
            if chains["O"] is None:  # 24.10.8 and 25.12.6: condition O scanned by the fwsbom-oraw kernel (note N1)
                fc = os.path.join(ROOT, "kaggle_out", "oraw", "compact", "conv", "%s_%s.json" % (rel, r["target"].replace("/", "-")))
                if os.path.exists(fc):
                    chains["O"] = json.load(open(fc, encoding="utf-8"))
        oraw = oraw_matches(rel, r["target"])
        if oraw is not None:
            chains["O-raw"] = oraw
        cvebin_comp = {}
        f = fu.get(tag)
        if f and not f.get("error"):
            chains["R"] = fu_json(tag, "grype_R.json")
            for side in ("A", "B"):
                cb = (f.get("cvebin_" + side) or {})
                if cb.get("cves") is not None:
                    # cve-bin-tool names NVD products; map them to the packages whose declared CPE has that product
                    prod2pkg = defaultdict(list)
                    for name in gt:
                        c = cpe_of(name)
                        if c:
                            prod2pkg[O.cpe_parts(c)[2]].append(name)
                    chains["C-" + side] = [dict(pkg=pk, cve=x.split(" ")[-1], related=[]) for x in cb["cves"]
                                           for pk in (prod2pkg.get(x.split(" ")[0]) or [x.split(" ")[0]])]
                cvebin_comp[side] = len(cb.get("components") or [])
        extra = defaultdict(set)
        for ms in chains.values():
            for cve, pkgs in cves_of(ms).items():
                for p in pkgs:
                    extra[p].add(cve)
        if os.environ.get("ORACLE_NO_EXTRA") == "1":  # sensitivity: candidates from the NVD product snapshot only
            extra = defaultdict(set)
        orc, excl = O.oracle_for_image(gt, cpe_of, bp_cache[rel], lambda n: extra.get(n, ()))
        oracle_set = {c for p in orc.values() for c in p["oracle"]}
        cna_only_set = {c for p in orc.values() for c in p.get("cna_only", [])}
        via_chain_set = {c for p in orc.values() for c in p.get("via_chain", [])} & oracle_set
        for name, p in orc.items():  # provenance of each unique (product, version, CVE) entry of the oracle
            for c in p["oracle"]:
                kind = ("via_chain" if c in p.get("via_chain", []) else "cna_only" if c in p.get("cna_only", []) else "nvd")
                old = PROV.get((p["cpe"], p["version"], c))
                rank = {"nvd": 0, "cna_only": 1, "via_chain": 2}
                if old is None or rank[kind] < rank[old]:  # the strongest evidence seen on any image wins
                    PROV[(p["cpe"], p["version"], c)] = kind
        backported = {c for p in orc.values() for c in p["backported"]}
        vulnerable = {c for p in orc.values() for c in p["vulnerable"]}
        # every NVD CVE of the products present in the oracle, whatever the version (to classify false alarms)
        product_cves = {x["id"] for p in orc.values() for x in (O.nvd(*p["cpe"].split(":")) or [])}
        row = dict(release=rel, target=r["target"], profile=r["profile"], pkg_db=r["pkg_db"], n_gt=r["n_gt"],
                   n_oracle_pkgs=len(orc), n_vulnerable_pkgs=sum(1 for p in orc.values() if p["oracle"]),
                   oracle_cves=len(oracle_set), backported_cves=len(backported), oracle_via_chain=len(via_chain_set),
                   **{"excl_" + k: v for k, v in excl.items()})
        # inventory and identity
        sa, sb = tar_json(tag, "syft_A.json"), tar_json(tag, "syft_B.json")
        names_a = {a["name"] for a in (sa or {}).get("artifacts", []) if a.get("type") in ("deb", "apk", "binary")}
        names_b = {a["name"] for a in (sb or {}).get("artifacts", []) if a.get("type") in ("deb", "apk", "binary")}
        row["syft_A_recall"] = len(set(gt) & names_a) / max(1, len(gt))
        row["syft_A_precision"] = len(set(gt) & names_a) / max(1, len(names_a))
        ver_a = {}
        for a in (sa or {}).get("artifacts", []):
            if a.get("type") in ("deb", "apk") and a.get("name") in gt:
                ver_a.setdefault(a["name"], set()).add(a.get("version", ""))
        row["syft_A_version_exact"] = sum(1 for n, v in gt.items() if v in ver_a.get(n, ())) / max(1, len(gt))
        row["syft_B_recall"] = len(set(gt) & names_b) / max(1, len(gt))
        row["syft_B_owned"] = len(r.get("syft_B_owned") or []) / max(1, len(gt))
        row.update({"id_" + k: v for k, v in identity(sa).items()})
        row.update({"comp_syft_" + k: v for k, v in compliance_syft(sa).items()})
        row["trivy_A_components"] = (r.get("trivy_A") or {}).get("components")
        row["trivy_B_components"] = (r.get("trivy_B") or {}).get("components")
        row["cvebin_A_components"] = len((r.get("cvebin_A") or {}).get("components") or [])
        row["cvebin_B_components"] = len((r.get("cvebin_B") or {}).get("components") or [])
        for side, n in cvebin_comp.items():
            row["cvebin_%s_components" % side] = n
        src = Counter()
        for p in orc.values():
            src.update(p.get("source", {}))
        row.update({"oracle_src_" + k: v for k, v in src.items()})
        # product of each oracle package, and the NVD CVEs of that product (to classify false alarms)
        prod_cves = {name: {x["id"] for x in (O.nvd(*p["cpe"].split(":")) or [])} for name, p in orc.items()}
        for c, ms in chains.items():
            if ms is None:
                row["recall_" + c] = None; continue
            det = cves_of(ms)
            hit = set(det) & oracle_set
            missed = oracle_set - set(det)
            row["missed_" + c] = len(missed)
            row["missed_cnaonly_" + c] = len(missed & cna_only_set)
            nvd_oracle = oracle_set - cna_only_set  # robustness: the oracle without amendment M3
            row["recallnvd_" + c] = len(set(det) & nvd_oracle) / len(nvd_oracle) if nvd_oracle else None
            row["recall_" + c] = len(hit) / len(oracle_set) if oracle_set else None
            row["detected_" + c] = len(det)
            fa = set(det) - oracle_set
            if c == "R":  # chain R also applies the backport filter of the repair (protocol section 3)
                row["recall_Rnobp"] = row["recall_R"]
                fa_before = len(fa)
                fa = fa - backported
                row["fa_R_removed_by_backport_filter"] = fa_before - len(fa)
            cls = Counter()
            for cve in fa:
                pk = det[cve]
                in_orc = [n for n in pk if n in orc]
                k = ("kernel" if all(is_kernel(n) for n in pk) else
                     "backported" if cve in backported else
                     "version_out_of_range" if any(cve in prod_cves[n] for n in in_orc) else
                     "unverifiable_package" if not in_orc else "unconfirmed_nvd")
                cls[k] += 1
                if k == "kernel":  # thousands per image from 24.10.8 on: the module list is summarised
                    fa_rows.append(dict(release=rel, target=r["target"], profile=r["profile"], chain=c, cve=cve,
                                        packages="kernel packages (%d)" % len(pk), cls=k, version="", cpe=""))
                    continue
                fa_rows.append(dict(release=rel, target=r["target"], profile=r["profile"], chain=c, cve=cve,
                                    packages=";".join(sorted(det[cve])), cls=k,
                                    version=";".join(O.upstream(gt.get(n, "")) for n in sorted(det[cve])),
                                    cpe=";".join((cpe_of(n) or "") for n in sorted(det[cve]))))
            row.update({"fa_%s_%s" % (c, k): v for k, v in cls.items()})
            row["fa_" + c] = len(fa)
        for name, p in orc.items():
            for cve in p["oracle"]:
                audit_pool.append(dict(kind="oracle", release=rel, package=name, cpe=p["cpe"], version=p["version"], cve=cve))
            det_a = set(cves_of(chains.get("A")).keys()) if chains.get("A") is not None else set()
            oracle_rows.append(dict(release=rel, target=r["target"], profile=r["profile"], package=name, cpe=p["cpe"],
                                    version=p["version"], n_oracle=len(p["oracle"]), n_cna_only=len(p.get("cna_only", [])),
                                    n_found_A=len(set(p["oracle"]) & det_a)))
            det_r = set(cves_of(chains["R"]).keys()) if chains.get("R") is not None else None
            for c in p["oracle"]:
                e = ENT.setdefault((p["cpe"], p["version"], c), dict(releases=set(), packages=set(), n_img=0, n_missed_R=0))
                e["releases"].add(rel); e["packages"].add(name); e["n_img"] += 1
                if det_r is not None and c not in det_r:
                    e["n_missed_R"] += 1
        rows.append(row)
    keys = sorted({k for r in rows for k in r})
    with open(os.path.join(OUT, "per_image.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys); w.writeheader(); w.writerows(rows)
    with open(os.path.join(OUT, "oracle_by_package.csv"), "w", newline="", encoding="utf-8") as f:
        if oracle_rows:
            w = csv.DictWriter(f, fieldnames=list(oracle_rows[0])); w.writeheader(); w.writerows(oracle_rows)
    with open(os.path.join(OUT, "false_alarms.csv"), "w", newline="", encoding="utf-8") as f:
        if fa_rows:
            w = csv.DictWriter(f, fieldnames=list(fa_rows[0])); w.writeheader(); w.writerows(fa_rows)
    # (the hand-audit sample is drawn by make_audit_sheet.py from oracle_entries.csv and false_alarms.csv; note N5)
    # provenance of the unique oracle entries, and oracle CVEs published after the Grype database was built
    db_built = "2026-11-23T06:28:32"
    pub = {}
    for (cpe, ver, c), kind in PROV.items():
        if kind == "via_chain":
            continue  # reported by Grype on the pinned database, hence published before it was built
        for x in O.nvd(*cpe.split(":")) or []:
            if x["id"] == c:
                pub[c] = x.get("published") or ""
    prov = dict(unique_entries=len(PROV), by_kind=dict(Counter(PROV.values())),
                cna_supported_not_nvd=sum(1 for k in PROV.values() if k in ("cna_only", "via_chain")),
                published_after_grype_db=sorted(c for c, d in pub.items() if d >= db_built))
    json.dump(prov, open(os.path.join(OUT, "oracle_provenance.json"), "w"), indent=1)
    with open(os.path.join(OUT, "oracle_entries.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["cpe", "version", "cve", "kind", "releases", "packages", "n_images", "n_images_missed_by_R"])
        for (cpe, ver, c), e in sorted(ENT.items()):
            w.writerow([cpe, ver, c, PROV.get((cpe, ver, c), ""), ";".join(sorted(e["releases"])),
                        ";".join(sorted(e["packages"])), e["n_img"], e["n_missed_R"]])
    print("oracle provenance:", {k: (v if not isinstance(v, list) else len(v)) for k, v in prov.items()})
    bad = sorted({b for b in BAD_FILES if b[1] != "grype_O.json"})
    json.dump(bad, open(os.path.join(OUT, "unreadable_files.json"), "w"), indent=0)
    print("unreadable or missing files (excluding grype_O.json):", len(bad), bad[:10])
    aggregate(rows)


def cluster_boot(rows, key, B=2000, seed=7, by_release=False):
    """Mean of key over images, 95% percentile interval from a bootstrap over (release, target) clusters, or over
    releases (by_release=True; sensitivity requested in review, since package versions are set by the release)."""
    vals = [(r["release"] + ("" if by_release else "|" + r["target"]), r.get(key)) for r in rows if r.get(key) is not None]
    if not vals:
        return None
    by = defaultdict(list)
    for c, v in vals:
        by[c].append(v)
    cl = list(by)
    mean = sum(v for _, v in vals) / len(vals)
    rnd = random.Random(seed); bs = []
    for _ in range(B):
        pick = [rnd.choice(cl) for _ in cl]
        xs = [v for c in pick for v in by[c]]
        bs.append(sum(xs) / len(xs))
    bs.sort()
    return dict(mean=round(mean, 4), lo=round(bs[int(0.025 * B)], 4), hi=round(bs[int(0.975 * B) - 1], 4), n=len(vals))


def aggregate(rows):
    ok = [r for r in rows if not r.get("error")]
    metrics = ["syft_A_recall", "syft_A_precision", "syft_A_version_exact", "syft_B_recall", "syft_B_owned", "id_purl", "id_dup", "id_cpe_suffix", "id_kmod_unknown",
               "trivy_A_components", "trivy_B_components", "cvebin_A_components", "cvebin_B_components", "oracle_cves",
               "n_vulnerable_pkgs", "backported_cves", "excl_kernel", "excl_no_cpe", "excl_snapshot", "excl_no_nvd",
               "n_oracle_pkgs", "fa_R_removed_by_backport_filter", "recall_Rnobp",
               "oracle_src_nvd_only", "oracle_src_cna_only", "oracle_src_both", "oracle_via_chain"] + \
              ["comp_syft_" + k for k in ("version", "purl", "cpe", "licence", "supplier", "dependencies", "hash_sha512")] + \
              ["recall_" + c for c in CHAINS_ALL] + ["recallnvd_" + c for c in CHAINS_ALL] + ["fa_" + c for c in CHAINS_ALL] + \
              ["fa_%s_%s" % (c, k) for c in CHAINS_ALL for k in FA_CLASSES]
    per = {}
    for rel in RELEASE_ORDER + ["opkg", "apk", "all"]:
        sub = [r for r in ok if r["release"] == rel or r["pkg_db"] == rel or rel == "all"]
        if sub:
            per[rel] = {m: cluster_boot(sub, m) for m in metrics}
            per[rel]["n_images"] = len(sub)
            if rel == "opkg":  # release-level resampling (five clusters) for the headline recalls
                for m in ("recall_A", "recall_A3", "recall_R0", "recall_R", "recall_O"):
                    per[rel]["relboot_" + m] = cluster_boot(sub, m, by_release=True)
    per["failed_images"] = [dict(release=r["release"], target=r["target"], profile=r["profile"], error=r["error"]) for r in rows if r.get("error")]
    json.dump(per, open(os.path.join(OUT, "per_release.json"), "w"), indent=1)
    print(json.dumps({k: (v if k == "failed_images" else {m: v.get(m) for m in ("n_images", "recall_A", "recall_R0", "recall_B")}) for k, v in per.items()}, indent=1)[:3000])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
