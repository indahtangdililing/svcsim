"""Build the paper figures from the CSV files in results/.

Usage:
    python scripts/make_figures.py [--results results] [--out docs/figures]
"""
from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Categorical slots in fixed order; text stays in neutral inks.
BLUE, ORANGE, AQUA, YELLOW = "#257de0", "#f47230", "#00b894", "#f2a600"
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
COL_W = 3.5  # one IEEE column, inches

plt.rcParams.update({
    "font.family": "serif", "font.serif": ["Times New Roman", "DejaVu Serif"],
    "font.size": 8, "axes.titlesize": 8, "axes.labelsize": 8,
    "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
    "axes.edgecolor": INK2, "axes.labelcolor": INK, "text.color": INK,
    "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False,
    "axes.spines.right": False, "axes.grid": True, "grid.color": GRID,
    "grid.linewidth": 0.6, "axes.axisbelow": True, "savefig.dpi": 300,
    "savefig.bbox": "tight", "lines.linewidth": 1.5,
})


def read(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def rate(cell: str) -> float:
    """'97.4% [96.2, 98.2]' -> 97.4"""
    return float(re.match(r"([\d.]+)%", cell).group(1))


def ci(cell: str):
    lo, hi = re.search(r"\[([\d.]+), ([\d.]+)\]", cell).groups()
    return float(lo), float(hi)


def fig_e1(res: Path, out: Path):
    rows = read(res / "e1_main.csv")
    levels = list(dict.fromkeys(r["level"] for r in rows))
    scen = list(dict.fromkeys(r["scenario"] for r in rows))
    short = ["A1", "A2", "A3", "A4a", "A4b", "A5", "Honest\n(FR)"]
    m = [[100 * float(next(r for r in rows if r["level"] == l and r["scenario"] == s)
                      ["online_rate"]) for s in scen] for l in levels]
    fig, ax = plt.subplots(figsize=(COL_W, 1.9))
    ax.imshow(m, cmap="Blues", vmin=0, vmax=130, aspect="auto")
    ax.grid(False)
    for i, row in enumerate(m):
        for j, v in enumerate(row):
            ax.text(j, i, f"{v:.0f}", ha="center", va="center",
                    color="white" if v > 60 else INK, fontsize=7)
    ax.set_xticks(range(len(short)), short)
    ax.set_yticks(range(len(levels)), levels)
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_title("Online detection rate (%), n = 1000 per cell", loc="left")
    fig.savefig(out / "fig_e1_matrix.png")
    plt.close(fig)


def fig_e2(res: Path, out: Path):
    rows = read(res / "e2_truncation.csv")
    t = [int(r["tag_bits"]) for r in rows]
    theo = [float(r["theoretical_p"]) for r in rows]
    emp = [float(r["empirical_p"]) for r in rows]
    fig, ax = plt.subplots(figsize=(COL_W, 2.0))
    ax.plot(t, theo, color=INK2, linestyle="--", label="theoretical 2^(−t)")
    for x, e, r in zip(t, emp, rows):
        lo, hi = [float(v) for v in r["ci95"].strip("[]").split(",")]
        if e > 0:
            ax.plot([x, x], [lo, hi], color=BLUE, linewidth=1)
            ax.plot(x, e, "o", color=BLUE, markersize=5)
        else:
            ax.plot(x, hi, "v", color=BLUE, markersize=5)
    ax.plot([], [], "o-", color=BLUE, markersize=5, linewidth=1,
            label="empirical, 95% CI\n(▼ = upper bound, 0 accepted)")
    ax.set_yscale("log")
    ax.set_ylim(1e-11, 1e-1)
    ax.set_xticks(t)
    ax.set_xlabel("tag length t (bits)")
    ax.set_ylabel("Pr[forged tag accepted]")
    ax.legend(frameon=False, loc="lower left")
    fig.savefig(out / "fig_e2_truncation.png")
    plt.close(fig)


def fig_e3(res: Path, out: Path):
    rows = read(res / "e3_sync.csv")
    periods = ["1", "10", "50", "200", "never"]
    fig, axes = plt.subplots(1, 3, figsize=(COL_W, 1.9), sharey=True)
    for ax, M in zip(axes, ["1", "3", "10"]):
        for strat, color, mk in (("random", BLUE, "o"), ("adaptive", ORANGE, "s")):
            pts = [next((r for r in rows if r["terminals"] == M and r["sync_period"] == p
                         and r["attacker"] == strat), None) for p in periods]
            if not any(pts):
                continue
            y = [rate(p["rate_ci95"]) for p in pts]
            lo = [y[i] - ci(p["rate_ci95"])[0] for i, p in enumerate(pts)]
            hi = [ci(p["rate_ci95"])[1] - y[i] for i, p in enumerate(pts)]
            ax.errorbar(range(5), y, yerr=[lo, hi], color=color, marker=mk,
                        markersize=3, capsize=1.5, linewidth=1.2, label=strat)
        ax.set_xticks(range(5), ["1", "10", "50", "200", "∞"], fontsize=6)
        ax.set_xlim(-0.4, 4.4)
        ax.set_title(f"M = {M}", loc="left")
    axes[1].set_xlabel("sync period S (global transactions)")
    axes[0].set_ylabel("rollback detected (%)")
    axes[0].set_ylim(-5, 105)
    handles, labels = axes[1].get_legend_handles_labels()
    fig.legend(handles, labels, frameon=False, loc="upper right", ncol=2,
               bbox_to_anchor=(1.0, 1.06))
    fig.savefig(out / "fig_e3_sync.png")
    plt.close(fig)


def fig_e4(res: Path, out: Path):
    rows = read(res / "e4_tearing.csv")
    labels = [r["level"] for r in rows]
    bricked = [rate(r["cards_bricked"]) for r in rows]
    silent = [rate(r["silent_balance_corruption"]) for r in rows]
    x = range(len(rows))
    w = 0.36
    fig, ax = plt.subplots(figsize=(COL_W, 2.0))
    b1 = ax.bar([i - w / 2 - 0.01 for i in x], bricked, w, color=BLUE, label="cards bricked")
    b2 = ax.bar([i + w / 2 + 0.01 for i in x], silent, w, color=ORANGE, hatch="////",
                edgecolor="white", linewidth=0, label="silent balance corruption")
    for bars in (b1, b2):
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.5,
                    f"{b.get_height():.1f}", ha="center", fontsize=6.5, color=INK)
    ax.set_xticks(list(x), labels)
    ax.set_ylabel("% of 1000 honest cards")
    ax.set_ylim(0, 75)
    ax.legend(frameon=False, loc="upper left")
    fig.savefig(out / "fig_e4_tearing.png")
    plt.close(fig)


def fig_e5(res: Path, out: Path):
    rows = read(res / "e5_overhead.csv")
    labels = [r["level"] for r in rows][::-1]
    mean = [float(r["mean_us"]) for r in rows][::-1]
    p95 = [float(r["p95_us"]) for r in rows][::-1]
    fig, ax = plt.subplots(figsize=(COL_W, 2.0))
    ax.barh(labels, mean, height=0.6, color=BLUE)
    ax.plot(p95, labels, "|", color=INK, markersize=8)
    for m, y in zip(mean, labels):
        ax.text(m - 3, y, f"{m:.0f}", va="center", ha="right", fontsize=6.5, color="white")
    ax.set_xlabel("time per debit (µs, Python): bar = mean, tick = p95")
    ax.grid(axis="y", visible=False)
    fig.savefig(out / "fig_e5_overhead.png")
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results")
    ap.add_argument("--out", default="docs/figures")
    a = ap.parse_args()
    res, out = Path(a.results), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for f in (fig_e1, fig_e2, fig_e3, fig_e4, fig_e5):
        f(res, out)
    print(f"figures -> {out}/")


if __name__ == "__main__":
    main()
