# -*- coding: utf-8 -*-
"""Numbers of the manuscript, computed from analysis/out (per_release.json, per_image.csv, false_alarms.csv) and the
campaign metadata. Writes manuscript/fills_results.json; every number in the text comes from here."""
import csv, glob, json, os, statistics as st
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
P = json.load(open(os.path.join(HERE, "out", "per_release.json"), encoding="utf-8"))
ROWS = list(csv.DictReader(open(os.path.join(HERE, "out", "per_image.csv"), encoding="utf-8")))
FA = list(csv.DictReader(open(os.path.join(HERE, "out", "false_alarms.csv"), encoding="utf-8")))
RELS = ["21.02.7", "22.03.7", "23.05.6", "24.10.0", "24.10.8", "25.12.6"]
F = {}


def m(group, key, part="mean"):
    v = (P.get(group) or {}).get(key)
    return v.get(part) if isinstance(v, dict) else None


def pct(x, d=0):
    return "–" if x is None else ("%." + str(d) + "f%%") % (100 * x)


def ci(group, key, d=0):
    lo, hi = m(group, key, "lo"), m(group, key, "hi")
    return "–" if lo is None else "[%s, %s]" % (pct(lo, d), pct(hi, d))


def num(x, d=1):
    return "–" if x is None else ("%." + str(d) + "f") % x


ok = [r for r in ROWS if not r.get("error")]
F["N_IMAGES"] = str(len(ok))
F["N_FAILED"] = str(len(ROWS) - len(ok))
F["N_PICKED"] = str(len(ROWS))
_nf = len(ROWS) - len(ok)
F["N_FAILED_PHRASE"] = ("one image could not be extracted and is excluded" if _nf == 1 else
                        "%d images could not be extracted and are excluded" % _nf)
F["N_PRODUCTS"] = str(len(glob.glob(os.path.join(ROOT, "oracle", "nvd", "*.json"))))
F["N_CVE5"] = "{:,}".format(len(glob.glob(os.path.join(ROOT, "oracle", "cve5", "*.json"))))
F["NVD_DATE"] = "23 November 2026"
F["GRYPE_DB_DATE"] = "23 November 2026"
for g in RELS + ["opkg", "apk"]:
    k = g.replace(".", "_").upper()
    for c in ("A", "B", "A3", "R0", "R", "O", "O-raw", "C-A", "C-B"):
        ck = c.replace("-", "").upper()
        F["REC_%s_%s" % (ck, k)] = pct(m(g, "recall_" + c))
        F["REC_%s_%s_CI" % (ck, k)] = ci(g, "recall_" + c)
        F["FA_%s_%s" % (ck, k)] = num(m(g, "fa_" + c))
        F["RECNVD_%s_%s" % (ck, k)] = pct(m(g, "recallnvd_" + c))
    for side in ("A", "B"):
        F["CVEBIN_%s_COMP_%s" % (side, k)] = num(m(g, "cvebin_%s_components" % side), 0)
    F["ORACLE_%s" % k] = num(m(g, "oracle_cves"))
    F["N_IMG_%s" % k] = str((P.get(g) or {}).get("n_images", 0))
    for x in ("purl", "dup", "cpe_suffix"):
        F["ID_%s_%s" % (x.upper(), k)] = pct(m(g, "id_" + x))
    for x in ("licence", "supplier", "dependencies"):
        F["COMP_%s_%s" % (x.upper(), k)] = pct(m(g, "comp_syft_" + x))
    F["SYFT_A_REC_%s" % k] = pct(m(g, "syft_A_recall"))
    F["SYFT_A_PREC_%s" % k] = pct(m(g, "syft_A_precision"))
    F["SYFT_A_VER_%s" % k] = pct(m(g, "syft_A_version_exact"))
    F["SYFT_B_REC_%s" % k] = pct(m(g, "syft_B_recall"), 1)
    F["SYFT_B_OWNED_%s" % k] = pct(m(g, "syft_B_owned"))
src = Counter()
for r in ok:
    for s in ("nvd_only", "cna_only", "both"):
        src[s] += float(r.get("oracle_src_" + s) or 0)
tot = sum(src.values()) or 1
F["ORACLE_SHARE_CNA_ONLY"] = pct(src["cna_only"] / tot)
F["ORACLE_SHARE_NVD_ONLY"] = pct(src["nvd_only"] / tot)
F["ORACLE_SHARE_BOTH"] = pct(src["both"] / tot)
ex = Counter()
for r in ok:
    for s in ("kernel", "no_cpe", "snapshot", "no_nvd"):
        ex[s] += float(r.get("excl_" + s) or 0)
ng = sum(float(r["n_gt"]) for r in ok)
F["EXCL_NO_CPE_SHARE"] = pct(ex["no_cpe"] / ng)
F["EXCL_NO_CPE_NONKERNEL_SHARE"] = pct(ex["no_cpe"] / max(1, ng - ex["kernel"]))
F["CPE_DECLARED_NONKERNEL_SHARE"] = pct(1 - (ex["no_cpe"] / max(1, ng - ex["kernel"])))
F["N_GT_MEAN"] = num(ng / max(1, len(ok)), 0)
F["CVE5_DATE"] = "26 November 2026"
OB = json.load(open(os.path.join(HERE, "out", "official_bom.json"), encoding="utf-8"))
F["N_OFFICIAL_SBOMS"] = str(OB["all"]["n_sboms"])
F["OFF_SPEC"] = ", ".join(OB["all"]["spec"])
F["OFF_CPE_SHARE"] = pct(OB["all"]["cpe"])
for rel in ("23.05.6", "24.10.0", "24.10.8", "25.12.6"):
    if rel in OB:
        F["OFF_CPE_SHARE_" + rel.replace(".", "_")] = pct(OB[rel]["cpe"])
F["OFF_LICENCE_SHARE"] = pct(OB["all"]["licence"])
F["OFF_PURL_SHARE"] = pct(OB["all"]["purl"])
F["OFF_SUPPLIER_SHARE"] = pct(OB["all"]["supplier"])
F["OFF_HASH_SHARE"] = pct(OB["all"]["hash"])
F["OFF_COMPONENTS"] = num(OB["all"]["components"], 0)
F["EXCL_KERNEL_SHARE"] = pct(ex["kernel"] / ng)
F["EXCL_SNAPSHOT_SHARE"] = pct(ex["snapshot"] / ng, 1)
F["TRIVY_MAX_COMPONENTS"] = str(max(int(float(r.get("trivy_A_components") or 0)) for r in ok))
cls = Counter((r["chain"], r["cls"]) for r in FA)
n_by_chain = Counter()
for r in ok:
    for c in ("A", "A3", "R0", "R", "O"):
        if r.get("detected_" + c) not in (None, ""):  # images on which the chain produced output
            n_by_chain[c] += 1
for c in ("A", "A3", "R0", "R", "O"):
    for k in ("kernel", "backported", "version_out_of_range", "unverifiable_package", "unconfirmed_nvd"):
        F["FAC_%s_%s" % (c, k.upper())] = num(cls[(c, k)] / max(1, n_by_chain[c]))
    F["FAC_%s_NONKERNEL" % c] = num(sum(cls[(c, k)] for k in ("backported", "version_out_of_range", "unverifiable_package",
                                                                  "unconfirmed_nvd")) / max(1, n_by_chain[c]))
# kernel CVEs per image on releases that declare a kernel CPE (24.10.8 and later)
for c in ("R", "O"):
    for rel in ("24.10.8", "25.12.6"):
        ran = [r for r in ok if r["release"] == rel and r.get("detected_" + c) not in (None, "")]
        kc = sum(1 for r in FA if r["cls"] == "kernel" and r["chain"] == c and r["release"] == rel)
        F["KERNEL_FA_%s_%s" % (c, rel.replace(".", "_"))] = "{:,}".format(round(kc / max(1, len(ran))))
for c in ("A", "A3", "R0", "R", "O"):
    have = [r for r in ok if r.get("missed_" + c) not in (None, "")]
    mi = sum(float(r["missed_" + c]) for r in have)
    mc = sum(float(r.get("missed_cnaonly_" + c) or 0) for r in have)
    F["MISSED_%s_TOTAL" % c] = "{:,}".format(int(mi))
    F["MISSED_CNAONLY_%s_SHARE" % c] = pct(mc / mi, 1) if mi else "–"
    F["MISSED_CNAONLY_%s_N" % c] = "{:,}".format(int(mc))
F["R0_MINUS_A3_FA"] = num(float(F["FAC_R0_NONKERNEL"]) - float(F["FAC_A3_NONKERNEL"]))
_a3, _r0 = m("opkg", "recall_A3"), m("opkg", "recall_R0")
F["R0_OVER_A3"] = ("%.1f" % (_r0 / _a3)) if _a3 and _r0 else "–"
for c in ("A", "A3", "R0", "R", "O"):  # recall weighted by oracle size: share of all oracle CVE instances reported
    for grp in ("opkg", "apk"):
        have = [r for r in ok if r["pkg_db"] == grp and r.get("missed_" + c) not in (None, "")]
        o = sum(float(r["oracle_cves"]) for r in have)
        F["MICRO_%s_%s" % (c, grp.upper())] = pct(1 - sum(float(r["missed_" + c]) for r in have) / o) if o else "–"
F["REC_A_OPKG_1D"] = pct(m("opkg", "recall_A"), 1)
OBP = list(csv.DictReader(open(os.path.join(HERE, "out", "oracle_by_package.csv"), encoding="utf-8")))
_hits = sum(int(r["n_found_A"]) for r in OBP)
F["A_BUSYBOX_SHARE"] = pct(sum(int(r["n_found_A"]) for r in OBP if r["cpe"] == "busybox:busybox") / max(1, _hits), 1)
for rel in RELS:
    imgs = {(r["target"], r["profile"]): float(r["oracle_cves"]) for r in ok if r["release"] == rel}
    bb = {(r["target"], r["profile"]): int(r["n_oracle"]) for r in OBP if r["release"] == rel and r["package"] == "busybox"}
    sh = [bb.get(k, 0) / v for k, v in imgs.items() if v]
    F["BB_SHARE_" + rel.replace(".", "_")] = pct(sum(sh) / len(sh)) if sh else "–"
for grp in ("opkg", "apk"):
    have = [r for r in ok if r["pkg_db"] == grp and r.get("missed_R") not in (None, "")]
    mi = sum(float(r["missed_R"]) for r in have)
    F["MISSED_CNAONLY_R_SHARE_" + grp.upper()] = pct(sum(float(r["missed_cnaonly_R"]) for r in have) / mi, 1) if mi else "–"
    F["MISSED_R_TOTAL_" + grp.upper()] = "{:,}".format(int(mi))
    F["ORACLE_TOTAL_" + grp.upper()] = "{:,}".format(int(sum(float(r["oracle_cves"]) for r in have)))
# ---- hand audit (blinded, stratified): numbers only once the author has answered
_ak = os.path.join(ROOT, "audit", "audit_key.csv")
F["N_AUDIT"] = str(sum(1 for _ in open(_ak, encoding="utf-8")) - 1) if os.path.exists(_ak) else "60"
_ar = os.path.join(ROOT, "audit", "audit_result.json")
if os.path.exists(_ar) and json.load(open(_ar, encoding="utf-8"))["all"]["answered"]:
    _a = json.load(open(_ar, encoding="utf-8"))
    _t = _a["all"]; _dec = _t["answered"] - _t["uncertain"]
    F["AUDIT_RESULT"] = ("The author agreed with the study on %d of the %d pairs that the sources allowed to decide "
                         "(%s, exact 95%% interval %s to %s); %d pairs were left undecided." % (
                             _t["agree"], _dec, pct(_t["agree"] / max(1, _dec)), pct(_t["ci"][0]), pct(_t["ci"][1]),
                             _t["uncertain"]))
else:
    F["AUDIT_RESULT"] = "AUDIT RESULT PENDING: to be filled from audit/audit_result.json before submission."
# ---- review round (26 Nov): provenance, candidate-rule sensitivity, release-level intervals, per-release verdicts
PV = json.load(open(os.path.join(HERE, "out", "oracle_provenance.json"), encoding="utf-8"))
F["N_ORACLE_UNIQUE"] = "{:,}".format(PV["unique_entries"])
F["N_CNA_SUPPORTED_UNIQUE"] = str(PV["cna_supported_not_nvd"])
F["N_VIA_CHAIN_UNIQUE"] = str(PV["by_kind"].get("via_chain", 0))
F["N_PUB_AFTER_DB"] = str(len(PV["published_after_grype_db"]))
F["ORACLE_SHARE_VIA_CHAIN"] = pct(sum(float(r.get("oracle_via_chain") or 0) for r in ok) / max(1, sum(float(r["oracle_cves"]) for r in ok)))
_px = os.path.join(HERE, "out", "per_release_noextra.json")  # ORACLE_NO_EXTRA=1 run (run_all.sh)
if os.path.exists(_px):
    _x = json.load(open(_px, encoding="utf-8"))
    for grp in ("opkg", "apk"):
        F["ORACLE_NOX_" + grp.upper()] = num(_x[grp]["oracle_cves"]["mean"])
        for c in ("A", "A3", "R0", "R", "O"):
            F["RECNOX_%s_%s" % (c, grp.upper())] = pct((_x[grp].get("recall_" + c) or {}).get("mean"))
for c in ("A", "A3", "R0", "R", "O"):
    v = (P.get("opkg") or {}).get("relboot_recall_" + c)
    F["REC_%s_OPKG_CIREL" % c] = "[%s, %s]" % (pct(v["lo"]), pct(v["hi"])) if v else "–"
H_REL = {}
for rel in RELS:
    k = rel.replace(".", "_")
    a, b, a3, r0, o = (m(rel, "recall_" + x) for x in ("A", "B", "A3", "R0", "O"))
    rows_rel = [r for r in ok if r["release"] == rel]
    verdict = lambda ok_: "holds" if ok_ else "fails"
    F["HR_H1_" + k] = verdict(all(float(r.get("trivy_A_components") or 0) == 0 and float(r.get("trivy_B_components") or 0) == 0
                                  for r in rows_rel))
    F["HR_H2_" + k] = verdict(a is not None and a < 0.20 and abs(a - (b or 0)) < 0.05) if rel != "25.12.6" else "–"
    F["HR_H3_" + k] = verdict((a3 or 0) <= 0.50 and (r0 or 0) > 0.80)
    F["HR_H4_" + k] = verdict((m(rel, "id_purl") or 0) > 0.95 and (a or 1) <= 0.50) if rel == "25.12.6" else "–"
    F["HR_H5_" + k] = verdict(o > (a or 0) and o < 0.60) if o is not None else "–"
    det_r0 = sum(float(r.get("detected_R0") or 0) for r in rows_rel)
    bp_r0 = sum(1 for r in FA if r["chain"] == "R0" and r["cls"] == "backported" and r["release"] == rel)
    F["HR_H6_" + k] = verdict(det_r0 > 0 and bp_r0 / det_r0 >= 0.10)
_bb = [r for r in OBP if r["release"] == "22.03.7" and r["package"] == "busybox"]
F["BB_CNAONLY_22_03_7"] = pct(sum(int(r["n_cna_only"]) for r in _bb) / max(1, sum(int(r["n_oracle"]) for r in _bb)))
_pn = os.path.join(HERE, "out", "per_release_noN2.json")  # written by run_all.sh with ORACLE_NO_N2=1
if os.path.exists(_pn):
    _q = json.load(open(_pn, encoding="utf-8"))
    F["N2_ORACLE_DELTA"] = num(m("all", "oracle_cves") - _q["all"]["oracle_cves"]["mean"])
    F["N2_MAX_RECALL_SHIFT"] = "%.1f" % (100 * max(abs((m("all", "recall_" + c) or 0) - ((_q["all"].get("recall_" + c) or {}).get("mean") or 0))
                                                   for c in ("A", "A3", "R0", "R", "O")))
F["ORACLE_TOTAL"] = "{:,}".format(int(sum(float(r["oracle_cves"]) for r in ok)))
F["BP_REMOVED_TOTAL"] = str(int(sum(float(r.get("fa_R_removed_by_backport_filter") or 0) for r in ok)))
# hypotheses (protocol section 6)
recA_opkg, recB_opkg = m("opkg", "recall_A"), m("opkg", "recall_B")
H = {}
H["H1"] = all(float(r.get("trivy_A_components") or 0) == 0 and float(r.get("trivy_B_components") or 0) == 0 for r in ok)
H["H2"] = recA_opkg is not None and recA_opkg < 0.20 and abs(recA_opkg - recB_opkg) < 0.05
H["H3"] = (m("opkg", "recall_A3") or 0) <= 0.50 and (m("opkg", "recall_R0") or 0) > 0.80
H["H4"] = (m("apk", "id_purl") or 0) > 0.95 and (m("apk", "recall_A") or 1) <= 0.50 if "apk" in P else None
oo = m("opkg", "recall_O")
H["H5"] = oo is not None and oo > recA_opkg and oo < 0.60
r0_fa = sum(cls[("R0", k)] for k in ("backported", "version_out_of_range", "unverifiable_package", "unconfirmed_nvd"))
r0_det = sum(float(r.get("detected_R0") or 0) for r in ok)
H["H6"] = r0_det > 0 and cls[("R0", "backported")] / r0_det >= 0.10
F["H6_SHARE"] = pct(cls[("R0", "backported")] / max(1, r0_det), 1)
F["N_REFUTED"] = ["none", "one", "two", "three", "four", "five", "all"][sum(1 for v in H.values() if v is False)]
for h, v in H.items():
    F[h + "_VERDICT"] = "not testable" if v is None else ("confirmed" if v else "refuted")
json.dump(F, open(os.path.join(ROOT, "manuscript", "fills_results.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print(len(F), "keys;", {h: F[h + "_VERDICT"] for h in H})
