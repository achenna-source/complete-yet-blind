# -*- coding: utf-8 -*-
"""Figure 1: study design. Top band: the chain that practitioners run on a firmware image (two conditions, three
generators, SBOM variants, one scanner). Bottom band: what the build itself records, from which the ground truth and
the vulnerability oracle are built. Dashed links: build data that the repaired variants reuse. Right: the measures."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle, FancyBboxPatch, FancyArrowPatch
import figstyle as fs

fs.apply()
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
os.makedirs(OUT, exist_ok=True)

fig = plt.figure(figsize=(7.2, 3.9))
ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 100); ax.set_ylim(0, 54); ax.axis("off")
STRIP = 3.3
TEAL, RED, BLUE, GREY = fs.ACCENT, fs.TOL["red"], fs.TOL["blue"], "#6B757C"


def band(x, y, w, h, label, fc, color):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.9", fc=fc, ec="none"))
    ax.text(x + 1.2, y + h - 1.2, label, fontsize=7.4, color=color, va="top", ha="left", zorder=8,
            bbox=dict(fc=fc, ec="none", pad=1.2))


def card(x, y, w, h, title, lines, color, size=6.9):
    ax.add_patch(Rectangle((x, y), w, h, fc="white", ec="#C3CBD0", lw=0.6, zorder=2))
    ax.add_patch(Rectangle((x, y + h - STRIP), w, STRIP, fc=color, ec="none", zorder=3))
    ax.text(x + 1.0, y + h - STRIP / 2 - 0.05, title, fontsize=7.7, color="white", va="center", ha="left", zorder=5)
    ax.text(x + 1.0, y + h - STRIP - 1.2, "\n".join(lines), fontsize=size, color=fs.INK, va="top", ha="left",
            linespacing=1.36, zorder=5)


def arrow(p0, p1, rad=0.0, ls="-", color=None):
    ax.add_patch(FancyArrowPatch(p0, p1, arrowstyle="-|>", mutation_scale=7.5, lw=0.85, color=color or fs.AXIS,
                                 zorder=6, connectionstyle="arc3,rad=%s" % rad, shrinkA=0, shrinkB=0, linestyle=ls))


def note(x, y, text, ha="center", va="bottom", size=6.6, color=None):
    ax.text(x, y, text, fontsize=size, color=color or fs.MUTED, ha=ha, va=va, zorder=7, linespacing=1.3)


band(0.6, 28.6, 78.4, 24.8, "WHAT PRACTITIONERS RUN  ·  post-hoc SBOM and scanner", "#F6E9EA", "#A2414C")
band(0.6, 0.6, 78.4, 26.4, "WHAT THE BUILD RECORDS  ·  ground truth", fs.ACCENT_TINT, TEAL)

# top chain
card(2.0, 31.0, 14.0, 17.2, "Firmware image", ["official OpenWrt", "image, SHA-256", "checked; SquashFS", "root extracted"], GREY)
card(22.2, 31.0, 15.0, 17.2, "SBOM generators", ["Syft 1.57.2", "Trivy 0.76.2", "cve-bin-tool 3.4", "(no database:", "could not run)"], RED)
card(43.4, 31.0, 17.4, 17.2, "SBOM variants", ["A    as generated", "A3  retyped", "R0  declared CPE", "R    R0 + backports", "O    OpenWrt's SBOM"], RED, size=6.6)
card(66.0, 31.0, 11.6, 17.2, "Scanner", ["Grype", "0.122.1,", "pinned", "database"], RED)
arrow((16.0, 41.0), (22.2, 41.0))
note(19.1, 41.6, "A", size=6.6, color=fs.INK)
arrow((16.0, 36.0), (22.2, 36.0))
note(19.1, 36.6, "B", size=6.6, color=fs.INK)
note(19.1, 31.4, "B: package\ndatabase\nremoved", size=5.9)
arrow((37.2, 39.6), (43.4, 39.6))
arrow((60.8, 39.6), (66.0, 39.6))

# bottom: build records
card(2.0, 3.0, 14.0, 15.8, "Package database", ["in the image: opkg", "status (to 24.10)", "or apk (25.12),", "exact packages", "and versions"], TEAL, size=6.4)
card(18.6, 3.0, 14.0, 15.8, "Package index", ["CPE that OpenWrt", "declares for each", "package (index or", "Makefile)"], TEAL, size=6.4)
card(35.2, 3.0, 14.0, 15.8, "Source tree", ["patches at the", "release commit", "that name a CVE:", "backported fixes"], TEAL, size=6.4)
card(51.8, 3.0, 13.4, 15.8, "Vulnerability data", ["NVD configurations", "CVE List v5", "affected ranges", "(CNA, ADP)"], BLUE, size=6.4)
ax.add_patch(Rectangle((67.6, 8.0), 10.0, 8.6, fc="white", ec=TEAL, lw=1.1, zorder=2))
ax.text(72.6, 14.6, "Oracle", fontsize=7.9, color=TEAL, ha="center", va="top", zorder=5)
ax.text(72.6, 11.6, "CVEs that\napply, per image", fontsize=6.2, color=fs.INK, ha="center", va="top", zorder=5, linespacing=1.3)
arrow((65.2, 12.3), (67.6, 12.3))
for x0 in (9.0, 25.6, 42.2):
    ax.plot([x0, x0], [3.0, 1.8], color=fs.AXIS, lw=0.85, zorder=6)
ax.plot([9.0, 72.6], [1.8, 1.8], color=fs.AXIS, lw=0.85, zorder=6)
arrow((72.6, 1.8), (72.6, 8.0))
# image -> build records (ground truth is read from the image itself)
# build data reused by the repaired variants
arrow((25.6, 18.8), (49.0, 31.0), rad=-0.18, ls="--", color=TEAL)
arrow((42.2, 18.8), (53.5, 31.0), rad=-0.12, ls="--", color=TEAL)
note(47.6, 24.2, "reused by R0 and R", ha="left", va="center", size=6.0, color=TEAL)

# measures
ax.add_patch(FancyBboxPatch((81.2, 0.6), 18.2, 52.8, boxstyle="round,pad=0,rounding_size=0.9", fc="#EEF1F3", ec="none"))
ax.text(82.4, 52.2, "MEASURES", fontsize=7.4, color=fs.INK, va="top")
blocks = [(39.5, "Inventory", "SBOM against the\npackage database"),
          (27.5, "Identity", "purl, CPE, duplicates;\nBSI TR-03183-2\nand NTIA elements"),
          (15.5, "Detection", "oracle recall per\nchain, with 95%\ncluster bootstrap"),
          (3.5, "Outside oracle", "kernel, backported,\nversion, package,\nunconfirmable")]
for y, t, d in blocks:
    ax.add_patch(Rectangle((82.4, y), 15.8, 9.6, fc="white", ec="#C3CBD0", lw=0.6, zorder=2))
    ax.text(83.4, y + 8.6, t, fontsize=7.4, color=TEAL if t in ("Detection", "Outside oracle") else "#A2414C", va="top", zorder=5)
    ax.text(83.4, y + 5.9, d, fontsize=6.0, color=fs.INK, va="top", zorder=5, linespacing=1.3)
arrow((77.6, 46.0), (82.4, 44.3))
arrow((77.6, 44.5), (82.4, 32.3))
note(79.9, 47.2, "SBOMs", size=5.8)
arrow((77.6, 35.0), (82.4, 21.5))
arrow((77.6, 33.5), (82.4, 9.5))
arrow((77.6, 13.0), (82.4, 19.5))
arrow((77.6, 11.0), (82.4, 7.5))
for ext in ("pdf", "png"):
    fig.savefig(os.path.join(OUT, "fig1_pipeline." + ext), dpi=300)
plt.close(fig)
print("fig1 written")
