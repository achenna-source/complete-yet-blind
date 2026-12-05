"""Figure identity of the firmware SBOM paper: Bahnschrift text, Paul Tol's colour-blind-safe 'bright' palette,
teal accent matched to the manuscript (0B6E69)."""
import matplotlib

INK, MUTED, AXIS, GRID = "#1B1F23", "#5F6B73", "#4A545B", "#E3E7EA"
ACCENT, ACCENT_TINT = "#0B6E69", "#E3F1EF"
TOL = dict(blue="#4477AA", cyan="#66CCEE", green="#228833", yellow="#CCBB44", red="#EE6677", purple="#AA3377",
           grey="#BBBBBB")
CHAIN = {"A": TOL["red"], "B": TOL["purple"], "A3": TOL["yellow"], "R": ACCENT, "R0": TOL["green"], "O": TOL["blue"],
         "O-raw": TOL["cyan"]}
TEXT, TEXT_B = "Bahnschrift", "Bahnschrift"


def apply():
    matplotlib.rcParams.update({
        "font.family": TEXT, "font.size": 8.5, "text.color": INK,
        "mathtext.fontset": "custom", "mathtext.rm": "Constantia", "mathtext.it": "Constantia:italic",
        "axes.edgecolor": AXIS, "axes.linewidth": 0.7, "axes.labelcolor": INK, "axes.labelsize": 8.5,
        "axes.spines.top": False, "axes.spines.right": False,
        "grid.color": GRID, "grid.linewidth": 0.6,
        "xtick.color": AXIS, "ytick.color": AXIS, "xtick.labelcolor": INK, "ytick.labelcolor": INK,
        "xtick.direction": "out", "ytick.direction": "out", "xtick.major.size": 3, "ytick.major.size": 3,
        "legend.frameon": False, "legend.fontsize": 8, "pdf.fonttype": 42, "savefig.dpi": 300,
    })


def panel_label(ax, letter, x=-0.09, y=1.04):
    ax.text(x, y, letter, transform=ax.transAxes, fontsize=12, fontweight="bold", color=INK, va="bottom", ha="left")


def title(ax, text):
    ax.set_title(text, fontsize=9.5, fontweight="bold", color=INK, loc="left", pad=8)
