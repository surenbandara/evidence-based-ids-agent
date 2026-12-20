"""Draw the result figures from the run folders, after the runs (the true classes are read for "decision right"):

    python docs/final-report/figures/make_results.py \
        --run "Run 1=results/evaluation/run1" --run "Run 2=results/evaluation/run2" --run "Final=results/evaluation/improved" \
        --baseline results/evaluation/baseline --improved results/evaluation/improved

- results_runs.png: the evaluation runs on the cases they all finished: mean time per case (with the share spent on
  replies that were sent back), how many cases used every required tool, how many stated decisions were right.
- results_time_by_step.png: where the final run's time went, per case.
- results_cache.png: the Part 4.2 pair, the system prompt not cached (baseline) versus cached (improved), on the
  baseline's cases: time, prompt preparation, energy, peak memory and input tokens; bars are means, dots are cases.
"""
import argparse
import json
import statistics
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
from evaluation.score import load_run  # noqa: E402

CASES = ROOT / "artifacts" / "evaluator" / "evaluation_cases.json"

BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"  # the first three validated categorical slots
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({"font.size": 9, "text.color": INK, "axes.labelcolor": INK2, "xtick.color": INK2,
                     "ytick.color": INK2, "axes.edgecolor": GRID, "axes.titlesize": 10, "axes.titleweight": "bold"})


def investigations(folder: Path) -> list[Path]:
    return sorted(p for p in Path(folder).glob("INV-*") if (p / "response.json").is_file())


def trace_times(folder: Path) -> dict:
    """Seconds per activity, from the trace: the model writing an answer, choosing a tool, compacting, replies sent
    back, the tools themselves, and preparing the system prompt."""
    t = {"writing the answer": 0.0, "choosing a tool": 0.0, "compacting the context": 0.0,
         "replies sent back": 0.0, "running the tools": 0.0, "reading the system prompt": 0.0}
    for e in json.loads((folder / "trace.json").read_text()):
        s = (e.get("duration_ms") or 0) / 1000
        if e.get("type") == "step" and e.get("name") == "prepare":
            t["reading the system prompt"] += s
        elif e.get("type") != "event":
            continue
        elif e["kind"] == "tool":
            t["running the tools"] += s
        elif e["status"] == "rejected":
            t["replies sent back"] += s
        elif e["name"] == "answer":
            t["writing the answer"] += s
        elif e["name"] == "compact":
            t["compacting the context"] += s
        else:
            t["choosing a tool"] += s
    return t


def style(ax, xgrid=True):
    ax.spines[["top", "right", "left"]].set_visible(False)
    if xgrid:
        ax.grid(axis="x", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)


def runs_figure(runs: dict[str, Path], out: Path) -> None:
    truth = {s["case_id"]: s["true_class"] for s in json.loads(CASES.read_text())["slots"]}
    loaded = {name: {r["case_id"]: (r, p) for p in investigations(f) for r in [load_run(p)]} for name, f in runs.items()}
    common = sorted(set.intersection(*(set(v) for v in loaded.values())))
    names = list(runs)
    fig, axes = plt.subplots(1, 3, figsize=(10, 0.6 * len(names) + 1.6), sharey=True,
                             gridspec_kw={"width_ratios": [2.2, 1, 1]})
    y = range(len(names))[::-1]
    for yi, name in zip(y, names):
        cases = [loaded[name][c] for c in common]
        sent_back = statistics.mean(trace_times(p)["replies sent back"] for _, p in cases)
        total = statistics.mean(r["resources"].get("seconds") or 0 for r, _ in cases)
        axes[0].barh(yi, total - sent_back, color=BLUE, height=0.55, edgecolor="white", lw=1.5)
        axes[0].barh(yi, sent_back, left=total - sent_back, color=ORANGE, height=0.55, edgecolor="white", lw=1.5)
        axes[0].text(total + 15, yi, f"{total:.0f} s ({sent_back / total:.0%} sent back)" if sent_back else
                     f"{total:.0f} s", va="center", color=INK)
        for ax, key in ((axes[1], "tools_complete"), (axes[2], "right")):
            k = sum(r["stated"] == truth.get(r["case_id"]) if key == "right" else r[key] for r, _ in cases)
            ax.barh(yi, k / len(cases), color=AQUA, height=0.55)
            ax.text(k / len(cases) + 0.04, yi, f"{k} of {len(cases)}", va="center", color=INK)
    axes[0].set_yticks(list(y), names)
    axes[0].set_title("Mean time per case (s)", loc="left")
    axes[0].set_xlim(0, max(a.get_xlim()[1] for a in axes[:1]) * 1.35)
    axes[0].legend(handles=[plt.Rectangle((0, 0), 1, 1, color=BLUE), plt.Rectangle((0, 0), 1, 1, color=ORANGE)],
                   labels=["other work", "replies sent back"], frameon=False, loc="lower right", fontsize=8)
    axes[1].set_title("Used every required tool", loc="left")
    axes[2].set_title("Decision right", loc="left")
    for ax in axes[1:]:
        ax.set_xlim(0, 1.45)
        ax.set_xticks([0, 0.5, 1], ["0%", "50%", "100%"])
    for ax in axes:
        style(ax)
    fig.suptitle(f"The same {len(common)} evaluation cases in each run, on the same laptop", x=0.01, ha="left",
                 color=INK2, fontsize=9)
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def time_by_step_figure(folder: Path, out: Path) -> None:
    times = [trace_times(p) for p in investigations(folder)]
    means = {k: statistics.mean(t[k] for t in times) for k in times[0]}
    items = sorted(means.items(), key=lambda kv: kv[1])
    fig, ax = plt.subplots(figsize=(7, 2.6))
    ax.barh(range(len(items)), [v for _, v in items], color=BLUE, height=0.55)
    total = sum(means.values())
    for i, (_, v) in enumerate(items):
        ax.text(v + total * 0.01, i, f"{v:.1f} s ({v / total:.0%})" if v >= 0.1 else f"{v * 1000:.0f} ms",
                va="center", color=INK)
    ax.set_yticks(range(len(items)), [k for k, _ in items])
    ax.set_xlim(0, max(means.values()) * 1.3)
    ax.set_title(f"Where the time goes: mean seconds per case, final run ({len(times)} cases)", loc="left")
    style(ax)
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def cache_figure(baseline: Path, improved: Path, out: Path) -> None:
    base = [load_run(p) for p in investigations(baseline)]
    cases = {r["case_id"] for r in base}
    better = [r for r in (load_run(p) for p in investigations(improved)) if r["case_id"] in cases]
    measures = [("Time per case (s)", lambda r: r["resources"].get("seconds")),
                ("Prompt preparation (s)", lambda r: r["resources"].get("prepare_s")),
                ("Energy per case (kJ)", lambda r: r.get("energy_j") and r["energy_j"] / 1000),
                ("Peak memory (GiB)", lambda r: r.get("peak_rss_gib")),
                ("Input tokens (thousands)", lambda r: r["resources"].get("tokens_in") and
                 r["resources"]["tokens_in"] / 1000)]
    same = all(json.loads((p / "response.json").read_text()).get("assessment") ==
               json.loads((q / "response.json").read_text()).get("assessment")
               for p in investigations(baseline) for q in investigations(improved)
               if load_run(p)["case_id"] == load_run(q)["case_id"])
    fig, axes = plt.subplots(1, len(measures), figsize=(12, 3.3))
    for ax, (title, get) in zip(axes, measures):
        for x, (runs, color) in enumerate(((base, BLUE), (better, ORANGE))):
            values = [v for v in (get(r) for r in runs) if v is not None]
            if not values:
                ax.text(x, 0, "not recorded", ha="center", va="bottom", color=INK2, fontsize=8)
                continue
            mean = statistics.mean(values)
            ax.bar(x, mean, color=color, width=0.6)
            ax.scatter([x] * len(values), values, s=14, color=INK, zorder=3)
            ax.text(x, mean, f"{mean:.1f}\n" if mean < 100 else f"{mean:,.0f}\n", ha="center", va="bottom",
                    color=INK, fontsize=8)
        ax.set_xticks([0, 1], ["not cached", "cached"])
        ax.set_title(title, loc="left", fontsize=9)
        ax.set_ylim(0, ax.get_ylim()[1] * 1.25)
        style(ax, xgrid=False)
        ax.grid(axis="y", color=GRID, lw=0.8)
    fig.suptitle(f"Prompt not cached (baseline, a process per case) vs cached (improved, one process), the same "
                 f"{len(base)} cases.\nBars are means, dots are cases; the first cached case pays the one-time warm-up. "
                 f"Energy: CPU measured (RAPL) + RAM estimated.{' The answers were identical.' if same else ''}",
                 x=0.01, ha="left", color=INK2, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(out, dpi=200)
    plt.close(fig)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--run", action="append", default=[], metavar="NAME=FOLDER",
                   help="an evaluation run's investigation folders, in the order to show them")
    p.add_argument("--baseline", type=Path)
    p.add_argument("--improved", type=Path)
    p.add_argument("--out", type=Path, default=Path(__file__).resolve().parent)
    a = p.parse_args()
    if a.run:
        runs = dict(r.split("=", 1) for r in a.run)
        runs_figure({k: Path(v) for k, v in runs.items()}, a.out / "results_runs.png")
        time_by_step_figure(Path(list(runs.values())[-1]), a.out / "results_time_by_step.png")
    if a.baseline and a.improved:
        cache_figure(a.baseline, a.improved, a.out / "results_cache.png")


if __name__ == "__main__":
    main()
