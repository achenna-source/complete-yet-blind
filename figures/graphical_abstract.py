# -*- coding: utf-8 -*-
"""Graphical abstract: three numbers that tell the paper (complete inventory, blind scanner, repaired identity),
read from manuscript/fills_results.json so that they match the text."""
import json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import figstyle as fs

fs.apply()
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
F = json.load(open(os.path.join(ROOT, "manuscript", "fills_results.json"), encoding="utf-8"))
OUT = os.path.join(HERE, "out")

fig = plt.figure(figsize=(6.64, 2.66))
ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 100); ax.set_ylim(0, 40); ax.axis("off")
ax.text(3, 36.2, "COMPLETE YET BLIND", fontsize=11.5, color=fs.INK, va="center")
ax.text(3, 32.4, "Firmware SBOMs against build-time ground truth: %s official OpenWrt images, 6 releases, 10 targets"
        % F["N_IMAGES"], fontsize=7.2, color=fs.MUTED, va="center")
panels = [(3, F["SYFT_A_REC_OPKG"], "of installed packages\nlisted by Syft", "package database in the image", fs.ACCENT),
          (36, F["REC_A_OPKG"], "of known CVEs reported\nby Syft + Grype", "same SBOM, as published", fs.TOL["red"]),
          (69, F["REC_R_OPKG"], "of known CVEs reported\nafter identity repair", "4 rules, OpenWrt's own data", fs.TOL["blue"])]
for x, big, lab, sub, col in panels:
    ax.add_patch(FancyBboxPatch((x, 7.2), 28, 21.5, boxstyle="round,pad=0,rounding_size=1.2", fc="white", ec="#C3CBD0", lw=0.7))
    ax.add_patch(FancyBboxPatch((x, 26.9), 28, 1.8, boxstyle="square,pad=0", fc=col, ec="none"))
    ax.text(x + 2, 19.4, big, fontsize=27, color=col, va="center")
    ax.text(x + 2, 12.6, lab, fontsize=7.6, color=fs.INK, va="center", linespacing=1.25)
    ax.text(x + 2, 8.9, sub, fontsize=6.4, color=fs.MUTED, va="center")
for x0 in (31.3, 64.3):
    ax.add_patch(FancyArrowPatch((x0, 18.0), (x0 + 4.4, 18.0), arrowstyle="-|>", mutation_scale=10, lw=1.1, color=fs.AXIS))
ax.text(3, 3.2, "What repair cannot recover: %s of the remaining misses are CVEs whose affected versions only the CNA "
        "record states." % F["MISSED_CNAONLY_R_SHARE"], fontsize=6.9, color=fs.INK, va="center")
for ext in ("pdf", "png"):
    fig.savefig(os.path.join(OUT, "graphical_abstract." + ext), dpi=300)
plt.close(fig)
print("graphical abstract written")
