"""Draw the Section V figures from results/benchmarks.csv.

    uv run benchmarks/plot_results.py

Figures are sized for one IEEE column (3.5 in wide) and saved as vector PDF (for
the paper) and 300-dpi PNG (for Word) in results/figures/.
"""

import csv
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CSV = ROOT / "results" / "benchmarks.csv"
OUT = ROOT / "results" / "figures"

# Validated categorical slots 1-3 (blue, orange, aqua) plus text inks.
SERIES = ["#257de0", "#f47230", "#00b894"]
TEXT, TEXT_2, GRID, SURFACE = "#191919", "#666666", "#e3e3e3", "#ffffff"
HATCH = [None, "////", "\\\\\\\\"]  # 45 and 135 degree texture so print in grayscale still works

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "STIXGeneral", "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "font.size": 8,
    "axes.edgecolor": TEXT_2,
    "axes.labelcolor": TEXT,
    "xtick.color": TEXT_2,
    "ytick.color": TEXT_2,
    "axes.linewidth": 0.6,
    "hatch.linewidth": 0.5,
    "hatch.color": SURFACE,
})


def load():
    with CSV.open() as f:
        rows = list(csv.DictReader(f))
    for row in rows:
        for key, value in row.items():
            try:
                row[key] = float(value)
            except ValueError:
                pass
    return rows


def style(ax, ylabel):
    ax.set_ylabel(ylabel)
    ax.set_xlabel("Number of officers $n$ (threshold $t = \\lfloor n/2 \\rfloor + 1$)")
    ax.grid(axis="y", color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)


def save(fig, name):
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / f"{name}.pdf", bbox_inches="tight")
    fig.savefig(OUT / f"{name}.png", dpi=300, bbox_inches="tight")
    plt.close(fig)
    print("wrote", OUT / f"{name}.pdf", "and .png")


def latency_breakdown(rows):
    """Fig. 1: where the time goes in one decision (secure configuration)."""
    full = sorted((r for r in rows if r["variant"] == "full"), key=lambda r: r["officers"])
    ns = [int(r["officers"]) for r in full]
    phases = [
        ("Ballot encryption (all officers)", [r["encrypt_per_officer_s"] * r["officers"] for r in full]),
        ("Policy + validity evaluation", [r["evaluate_s"] for r in full]),
        ("Joint decryption", [r["partial_decrypt_per_officer_s"] * r["officers"] + r["combine_s"] for r in full]),
    ]
    fig, ax = plt.subplots(figsize=(3.5, 2.3))
    x = range(len(ns))
    bottom = [0.0] * len(ns)
    for (label, values), color, hatch in zip(phases, SERIES, HATCH):
        ax.bar(x, values, width=0.55, bottom=bottom, color=color, hatch=hatch, label=label,
               edgecolor=SURFACE, linewidth=0.8)
        bottom = [b + v for b, v in zip(bottom, values)]
    for xi, total in zip(x, bottom):
        ax.text(xi, total + 0.02, f"{total:.2f} s", ha="center", va="bottom", color=TEXT, fontsize=7)
    ax.set_xticks(list(x), [str(n) for n in ns])
    ax.set_ylim(0, max(bottom) * 1.35)
    style(ax, "Time per decision (s)")
    ax.legend(frameon=False, fontsize=7, loc="upper left", labelcolor=TEXT)
    save(fig, "fig_latency_breakdown")


def security_cost(rows):
    """Fig. 2: total decision time with and without each security feature."""
    variants = [
        ("full", "Secure (flooding + validity check)"),
        ("no_check", "Without validity check"),
        ("no_flooding", "Without noise flooding"),
    ]
    fig, ax = plt.subplots(figsize=(3.5, 2.3))
    for (key, label), color, marker in zip(variants, SERIES, ["o", "s", "^"]):
        sel = sorted((r for r in rows if r["variant"] == key), key=lambda r: r["officers"])
        if not sel:
            continue
        ns = [int(r["officers"]) for r in sel]
        ys = [r["total_s"] for r in sel]
        ax.plot(ns, ys, color=color, linewidth=1.4, marker=marker, markersize=4.5,
                markeredgecolor=SURFACE, markeredgewidth=0.6, label=label)
    ns_all = sorted({int(r["officers"]) for r in rows})
    ax.set_xticks(ns_all)
    ax.set_ylim(bottom=0)
    style(ax, "Time per decision (s)")
    ax.legend(frameon=False, fontsize=7, loc="upper left", labelcolor=TEXT)
    save(fig, "fig_security_cost")


def main():
    if not CSV.exists():
        sys.exit(f"{CSV} not found: run `uv run benchmarks/run_benchmarks.py` first")
    rows = load()
    latency_breakdown(rows)
    security_cost(rows)


if __name__ == "__main__":
    main()
