# -*- coding: utf-8 -*-
"""Figures 2 to 4 of the firmware SBOM paper, from analysis/out/per_release.json and false_alarms.csv.
Fig. 2: oracle recall per chain and release (95% cluster-bootstrap intervals).
Fig. 3: where the known vulnerabilities are lost (detected as is, recovered by retyping, recovered by declared identity,
        still missed), per release.
Fig. 4: reported CVEs outside the oracle per image, by class, for each chain (pooled over releases)."""
import csv, json, os
from collections import Counter, defaultdict
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import figstyle as fs

fs.apply()
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, "out"); os.makedirs(OUT, exist_ok=True)
P = json.load(open(os.path.join(ROOT, "analysis", "out", "per_release.json"), encoding="utf-8"))
RELS = [r for r in ["21.02.7", "22.03.7", "23.05.6", "24.10.0", "24.10.8", "25.12.6"] if r in P]


def m(rel, key, part="mean"):
    v = (P.get(rel, {}).get(key) or {})
    return v.get(part) if isinstance(v, dict) else None


# ---------------------------------------------------------------- Fig. 2
fig, ax = plt.subplots(figsize=(7.2, 3.2))
chains = [("A", "Syft + Grype, as published (A)"), ("B", "without package database (B)"),
          ("A3", "retyped (A3)"), ("R", "repaired identity (R)"), ("O", "OpenWrt's own SBOM (O)")]
off = {c: (i - 2) * 0.13 for i, (c, _) in enumerate(chains)}
for c, lab in chains:
    xs, ys, lo, hi = [], [], [], []
    for i, rel in enumerate(RELS):
        y = m(rel, "recall_" + c)
        if y is None:
            continue
        xs.append(i + off[c]); ys.append(y)
        lo.append(y - (m(rel, "recall_" + c, "lo") or y)); hi.append((m(rel, "recall_" + c, "hi") or y) - y)
    if xs:
        ax.errorbar(xs, ys, yerr=[lo, hi], fmt="o", ms=5.5, color=fs.CHAIN[c], ecolor=fs.CHAIN[c], elinewidth=1.0,
                    capsize=2, label=lab, mec="white", mew=0.6, zorder=3)
ax.set_xticks(range(len(RELS))); ax.set_xticklabels(RELS)
ax.set_ylim(0, 1.02); ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0]); ax.set_yticklabels(["0%", "25%", "50%", "75%", "100%"])
ax.yaxis.grid(True); ax.set_axisbelow(True)
ax.set_ylabel("Known vulnerabilities reported")
if "25.12.6" in RELS:
    k = RELS.index("25.12.6")
    ax.axvspan(k - 0.5, k + 0.5, color=fs.ACCENT_TINT, lw=0, zorder=0)
    ax.text(k, 1.0, "apk", ha="center", va="top", fontsize=7.5, color=fs.ACCENT)
ax.legend(ncol=3, loc="upper center", bbox_to_anchor=(0.5, -0.12), handletextpad=0.3, columnspacing=1.2)
for ext in ("pdf", "png"):
    fig.savefig(os.path.join(OUT, "fig2_recall." + ext), bbox_inches="tight")
plt.close(fig)

# ---------------------------------------------------------------- Fig. 3
fig, ax = plt.subplots(figsize=(7.2, 2.9))
segs = [("detected as published", fs.CHAIN["A"]), ("recovered by retyping", fs.CHAIN["A3"]),
        ("recovered by declared identity", fs.CHAIN["R"]), ("missed with correct identity", "#D9DEE2")]
for i, rel in enumerate(RELS):
    a, a3, r = (m(rel, "recall_A") or 0), (m(rel, "recall_A3") or 0), (m(rel, "recall_R") or 0)
    parts = [a, max(0, a3 - a), max(0, r - max(a, a3)), max(0, 1 - max(r, a3, a))]
    left = 0
    for (lab, col), w in zip(segs, parts):
        ax.barh(i, w, left=left, color=col, height=0.62, label=lab if i == 0 else None, edgecolor="white", lw=0.6)
        if w >= 0.07:
            ax.text(left + w / 2, i, "%.0f%%" % (100 * w), ha="center", va="center", fontsize=7.2,
                    color="white" if col not in ("#D9DEE2", fs.CHAIN["A3"]) else fs.INK)
        left += w
ax.set_yticks(range(len(RELS))); ax.set_yticklabels(RELS); ax.invert_yaxis()
ax.set_xlim(0, 1); ax.set_xticks([0, 0.25, 0.5, 0.75, 1]); ax.set_xticklabels(["0%", "25%", "50%", "75%", "100%"])
ax.set_xlabel("Share of the known vulnerabilities of an image (mean over images)")
ax.legend(ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.2), handlelength=1.2, columnspacing=1.0)
for ext in ("pdf", "png"):
    fig.savefig(os.path.join(OUT, "fig3_losses." + ext), bbox_inches="tight")
plt.close(fig)

# ---------------------------------------------------------------- Fig. 4
rows = list(csv.DictReader(open(os.path.join(ROOT, "analysis", "out", "false_alarms.csv"), encoding="utf-8")))
n_img = defaultdict(int)  # images on which each chain produced output (same denominator as the text)
for r in csv.DictReader(open(os.path.join(ROOT, "analysis", "out", "per_image.csv"), encoding="utf-8")):
    if r.get("error"):
        continue
    for c in ("A", "A3", "R0", "R", "O"):
        if r.get("detected_" + c) not in (None, ""):
            n_img[c] += 1
classes = [("backported", "fixed by a backported patch", fs.TOL["red"]),
           ("version_out_of_range", "version outside the affected range", fs.TOL["yellow"]),
           ("unconfirmed_nvd", "no NVD or CNA evidence for the product", fs.TOL["grey"]),
           ("unverifiable_package", "package outside the oracle", fs.TOL["cyan"])]
chains4 = ["A", "A3", "R0", "R", "O"]
cnt = Counter((r["chain"], r["cls"]) for r in rows)
kern = Counter(r["chain"] for r in rows if r["cls"] == "kernel")
fig, ax = plt.subplots(figsize=(7.2, 2.6))
for i, c in enumerate(chains4):
    left = 0
    n_c = n_img[c]
    for k, lab, col in classes:
        w = cnt.get((c, k), 0) / max(1, n_c)
        ax.barh(i, w, left=left, color=col, height=0.6, label=lab if i == 0 else None, edgecolor="white", lw=0.6)
        left += w
    note = "  + kernel CVEs from 24.10.8 on (Section 4.4)" if kern.get(c) else ""
    ax.text(left, i, " %.1f%s" % (left, note), va="center", fontsize=7.4, color=fs.MUTED)
ax.set_yticks(range(len(chains4))); ax.set_yticklabels(["A", "A3", "R0", "R", "O"]); ax.invert_yaxis()
ax.set_xlabel("Reported CVEs outside the oracle, per image")
ax.legend(ncol=2, loc="upper center", bbox_to_anchor=(0.45, -0.25), handlelength=1.2)
for ext in ("pdf", "png"):
    fig.savefig(os.path.join(OUT, "fig4_false_alarms." + ext), bbox_inches="tight")
plt.close(fig)
print("figures written to", OUT)
