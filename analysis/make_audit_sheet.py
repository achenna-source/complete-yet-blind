# -*- coding: utf-8 -*-
"""Blinded, stratified hand audit of the oracle (protocol section 4, redesigned after review; declared as a deviation).

Five strata of 12 pairs each, drawn with a fixed seed from the final analysis outputs:
  S1 oracle CVEs supported by an NVD configuration;
  S2 oracle CVEs supported only by CNA or ADP data, candidate from the NVD product snapshot;
  S3 oracle CVEs supported only by CNA or ADP data, candidate supplied by a measured chain;
  S4 oracle CVEs missed by the repaired chain R on at least one image (not already drawn);
  S5 reports outside the oracle (classes: backported fix, version outside the range, no NVD or CNA evidence).
The workbook shows no stratum, no oracle decision and no evidence collected by the study: for each pair, the auditor
answers from primary sources (1) whether the shipped upstream version is affected and (2) whether OpenWrt fixes it by a
patch in that release. Rows are shuffled. The expected answers stay in audit/audit_key.csv.
  python make_audit_sheet.py            build the workbook (never overwrites one that holds answers)
  python make_audit_sheet.py --from-docx audit/Cahier_audit_60_paires.docx   copy the answers of the Word workbook
  python make_audit_sheet.py --summary  agreement per stratum with exact 95% intervals -> audit/audit_result.json"""
import csv, json, math, os, random, re, sys
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.worksheet.datavalidation import DataValidation

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DST = os.path.join(ROOT, "audit")
os.makedirs(DST, exist_ok=True)
XLSX = os.path.join(DST, "audit_sheet.xlsx")
KEY = os.path.join(DST, "audit_key.csv")
PER = 12
STRATA = {"S1": "oracle, NVD configuration", "S2": "oracle, CNA or ADP only (NVD snapshot candidate)",
          "S3": "oracle, CNA or ADP only (candidate from a measured chain)", "S4": "oracle, missed by chain R",
          "S5": "outside the oracle"}


def shipped_version(release, package):
    """Upstream version of the source package that ships `package` (used when the scanner reported no version)."""
    src = json.load(open(os.path.join(ROOT, "oracle", "meta", "meta_%s.json" % release), encoding="utf-8"))["sources"]
    hit = [v for v in src.values() if package in v.get("binaries", [])] or \
          [v for v in src.values() if any(b and (package.startswith(b) or b.startswith(package)) for b in v["binaries"])]
    if not hit:
        return ""
    m = re.search(r"([0-9][0-9A-Za-z._~+-]*)\)*$", hit[0]["version"])
    return re.sub(r"-stable$", "", m.group(1) if m else hit[0]["version"])


def draw():
    rnd = random.Random(20261126)
    ent = list(csv.DictReader(open(os.path.join(HERE, "out", "oracle_entries.csv"), encoding="utf-8")))
    pick, used = [], set()

    def take(pool, stratum, expect):
        pool = [x for x in pool if (x["cpe"], x["version"], x["cve"]) not in used]
        for x in rnd.sample(pool, min(PER, len(pool))):
            used.add((x["cpe"], x["version"], x["cve"]))
            pick.append(dict(stratum=stratum, release=x["releases"].split(";")[0], package=x["packages"].split(";")[0],
                             cpe=x["cpe"], version=x["version"], cve=x["cve"], expect_affected="oui", expect_patched=expect))
    take([x for x in ent if x["kind"] == "nvd"], "S1", "non")
    take([x for x in ent if x["kind"] == "cna_only"], "S2", "non")
    take([x for x in ent if x["kind"] == "via_chain"], "S3", "non")
    take([x for x in ent if int(x["n_images_missed_by_R"]) > 0], "S4", "non")
    fa = [x for x in csv.DictReader(open(os.path.join(HERE, "out", "false_alarms.csv"), encoding="utf-8"))
          if x["cls"] in ("backported", "version_out_of_range", "unconfirmed_nvd")]
    # the row order of false_alarms.csv follows set iteration in analyze.py; sort it so the draw depends on content only
    fa.sort(key=lambda x: (x["release"], x["target"], x["profile"], x["chain"], x["cve"], x["packages"], x["cls"]))
    seen, uniq = set(), []
    for x in fa:
        k = (x["release"], x["packages"].split(";")[0], x["cve"])
        if k not in seen and (x["cpe"] or "").split(";")[0]:
            seen.add(k); uniq.append(x)
    for x in rnd.sample(uniq, min(PER, len(uniq))):
        cpe = x["cpe"].split(";")[0].replace("cpe:/a:", "").replace("cpe:/o:", "")
        cpe = ":".join(cpe.split(":")[:2])
        pick.append(dict(stratum="S5:" + x["cls"], release=x["release"], package=x["packages"].split(";")[0], cpe=cpe,
                         version=x["version"].split(";")[0] or shipped_version(x["release"], x["packages"].split(";")[0]),
                         cve=x["cve"],
                         expect_affected="oui" if x["cls"] == "backported" else "non",
                         expect_patched="oui" if x["cls"] == "backported" else ""))
    rnd.shuffle(pick)
    for i, x in enumerate(pick, 1):
        x["id"] = i
    return pick


def main():
    if os.path.exists(XLSX):
        try:
            if any(r[9].value or r[10].value for r in load_workbook(XLSX)["Audit"].iter_rows(min_row=2)):
                print("audit sheet already holds answers; not regenerated"); return
        except Exception:
            pass
    pick = draw()
    with open(KEY, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["id", "stratum", "release", "package", "cpe", "version", "cve",
                                          "expect_affected", "expect_patched"])
        w.writeheader(); w.writerows(pick)
    wb = Workbook()
    ins = wb.active; ins.title = "Consignes"
    text = [
        "Audit manuel de l'oracle, à l'aveugle (%d paires tirées au hasard, graine fixe 20261126)" % len(pick),
        "",
        "Chaque ligne de l'onglet Audit donne une version d'OpenWrt, un paquet, la version amont livrée, le produit",
        "(fournisseur:produit) et une CVE. La feuille ne dit pas ce que l'étude a conclu : jugez à partir des sources.",
        "",
        "Question 1 (colonne J) : la version amont livrée est-elle affectée par cette CVE ?",
        "    Sources : fiche NVD, fiche CVE.org (plages « affected » du CNA), avis de sécurité du projet amont.",
        "Question 2 (colonne K) : OpenWrt corrige-t-il cette CVE par un correctif dans cette version ?",
        "    Source : la recherche de la CVE dans le code d'OpenWrt (lien de la colonne I), dossier patches/ du paquet.",
        "Réponses possibles : oui, non, incertain. Une phrase dans « Note » si la réponse n'est pas évidente.",
        "",
        "Comptez environ cinq minutes par ligne. Enregistrez ensuite le fichier dans Excel.",
    ]
    for i, t in enumerate(text, 1):
        ins.cell(row=i, column=1, value=t)
    ins["A1"].font = Font(bold=True, size=12)
    ins.column_dimensions["A"].width = 110
    ws = wb.create_sheet("Audit")
    ws.append(["#", "Version OpenWrt", "Paquet", "Version amont livrée", "Produit (fournisseur:produit)", "CVE",
               "Lien NVD", "Lien CVE.org", "Recherche dans OpenWrt", "Q1 : version affectée ?",
               "Q2 : corrigée par un patch OpenWrt ?", "Note"])
    for x in pick:
        ws.append([x["id"], x["release"], x["package"], x["version"], x["cpe"], x["cve"],
                   "https://nvd.nist.gov/vuln/detail/" + x["cve"], "https://www.cve.org/CVERecord?id=" + x["cve"],
                   "https://github.com/search?q=org%%3Aopenwrt+%s&type=code" % x["cve"], "", "", ""])
    dv = DataValidation(type="list", formula1='"oui,non,incertain"', allow_blank=True)
    ws.add_data_validation(dv); dv.add("J2:K%d" % (len(pick) + 1))
    for col, w_ in zip("ABCDEFGHIJKL", [4, 10, 20, 14, 26, 16, 30, 30, 30, 16, 18, 40]):
        ws.column_dimensions[col].width = w_
    for c in ws[1]:
        c.font = Font(bold=True, color="FFFFFF"); c.fill = PatternFill("solid", fgColor="0B6E69")
    fill = PatternFill("solid", fgColor="E3F1EF")
    for row in ws.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")
        for c in row[9:12]:
            c.fill = fill
    ws.freeze_panes = "B2"
    wb.properties.creator = wb.properties.lastModifiedBy = "Abdelbassette Chenna"
    wb.save(XLSX)
    print("audit sheet:", XLSX, len(pick), "rows; key:", KEY)


def exact_ci(k, n, a=0.05):
    """Clopper-Pearson interval by bisection on the binomial distribution."""
    def cdf(x, p):
        return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(0, x + 1))

    def solve(f):
        lo, hi = 0.0, 1.0
        for _ in range(60):
            mid = (lo + hi) / 2
            if f(mid):
                hi = mid
            else:
                lo = mid
        return (lo + hi) / 2
    low = 0.0 if k == 0 else solve(lambda p: 1 - cdf(k - 1, p) >= a / 2)
    high = 1.0 if k == n else solve(lambda p: cdf(k, p) <= a / 2)
    return low, high


def from_docx(path, xlsx=XLSX):
    """Copy the answers of the Word audit workbook (content controls tagged Q1_nn, Q2_nn, N_nn) into the xlsx."""
    import xml.etree.ElementTree as ET
    import zipfile
    W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    root = ET.fromstring(zipfile.ZipFile(path).read("word/document.xml"))
    ans = {}
    for sdt in root.iter(W + "sdt"):
        pr = sdt.find(W + "sdtPr")
        tag = pr.find(W + "tag") if pr is not None else None
        if tag is None:
            continue
        shown = pr.find(W + "showingPlcHdr") is not None
        text = "".join(t.text or "" for t in sdt.find(W + "sdtContent").iter(W + "t")).strip()
        ans[tag.get(W + "val")] = "" if shown else text
    wb = load_workbook(xlsx)
    ws = wb["Audit"]
    done = bad = 0
    for row in ws.iter_rows(min_row=2):
        if row[0].value is None:
            continue
        n = int(row[0].value)
        q1, q2, note = (ans.get("%s_%02d" % (k, n), "") for k in ("Q1", "Q2", "N"))
        for v in (q1, q2):
            if v and v not in ("oui", "non", "incertain"):
                print("pair %d: unexpected answer %r" % (n, v)); bad += 1
        row[9].value, row[10].value, row[11].value = q1 or None, q2 or None, note or None
        done += bool(q1 and q2)
    if bad:
        sys.exit("answers not copied: %d unexpected values" % bad)
    wb.properties.lastModifiedBy = "Abdelbassette Chenna"
    wb.save(xlsx)
    print("copied from %s: %d of %d pairs fully answered -> %s" % (os.path.basename(path), done, ws.max_row - 1, xlsx))


def summary():
    key = {int(x["id"]): x for x in csv.DictReader(open(KEY, encoding="utf-8"))}
    ws = load_workbook(XLSX)["Audit"]
    res = {}
    for r in ws.iter_rows(min_row=2, values_only=True):
        if r[0] is None:
            continue
        x = key[int(r[0])]
        q1, q2 = (str(r[9] or "").strip().lower(), str(r[10] or "").strip().lower())
        s = x["stratum"].split(":")[0]
        d = res.setdefault(s, dict(n=0, answered=0, uncertain=0, agree=0))
        d["n"] += 1
        if not q1:
            continue
        d["answered"] += 1
        if q1 == "incertain" or (x["expect_patched"] and q2 == "incertain"):
            d["uncertain"] += 1; continue
        ok = q1 == x["expect_affected"] and (not x["expect_patched"] or q2 == x["expect_patched"])
        d["agree"] += ok
    tot = dict(n=0, answered=0, uncertain=0, agree=0)
    for s, d in res.items():
        decided = d["answered"] - d["uncertain"]
        d["ci"] = exact_ci(d["agree"], decided) if decided else None
        for k in tot:
            tot[k] += d[k]
    dec = tot["answered"] - tot["uncertain"]
    tot["ci"] = exact_ci(tot["agree"], dec) if dec else None
    res["all"] = tot
    json.dump(res, open(os.path.join(DST, "audit_result.json"), "w"), indent=1)
    for s, d in sorted(res.items()):
        print(s, STRATA.get(s, "all strata"), d)


if __name__ == "__main__":
    if "--from-docx" in sys.argv:
        i = sys.argv.index("--from-docx")
        from_docx(sys.argv[i + 1], sys.argv[sys.argv.index("--xlsx") + 1] if "--xlsx" in sys.argv else XLSX)
    elif "--summary" in sys.argv:
        summary()
    else:
        main()
