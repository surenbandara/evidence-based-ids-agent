"""Draw Figure 1 (the system's architecture): python docs/final-report/figures/make_architecture.py"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

BLUE, GREEN, GREY, ORANGE, RED = "#dbe8f6", "#dcefdc", "#eeeeee", "#fbe7cf", "#f6dada"
fig, ax = plt.subplots(figsize=(12, 6.6))
ax.set_xlim(0, 120)
ax.set_ylim(0, 66)
ax.axis("off")


def box(x, y, w, h, text, color, size=8.2, weight="normal"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.2", fc=color, ec="#555555",
                                lw=0.9))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=size, weight=weight, wrap=True)


def arrow(x1, y1, x2, y2, text="", both=False):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="<|-|>" if both else "-|>", mutation_scale=11,
                                 lw=0.9, color="#333333"))
    if text:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 1.0, text, ha="center", va="bottom", fontsize=7, style="italic")


box(1, 52, 22, 10, "Investigation request\n\"Investigate flow case-NNNNNN.\nIs it benign or an attack?\"", GREY, 7.4)
box(30, 47, 32, 17, "Agent loop (ReAct)\nQwen3-1.7B Q8_0, llama.cpp, CPU\nJSON grammar per reply:\nreasoning · plan · action · args\n"
    "system prompt KV cache", BLUE, weight="bold")
box(30, 33, 32, 10, "Harness controls\nlimits (calls, time, context) · repeat guard\ncompaction checkpoint (75% context)\n"
    "completion guard: verdict needs all 5 tools", BLUE, size=7.6)
box(70, 56, 22, 7, "query_flows\nSQL condition, read-only", GREEN, 7.6)
box(70, 47.5, 22, 7, "inspect_traffic\nvalues + benign reference", GREEN, 7.6)
box(70, 39, 22, 7, "run_detector\nrandom forest, 4 class scores", GREEN, 7.6)
box(70, 30.5, 22, 7, "explain_prediction\nTreeSHAP, 20 grouped columns", GREEN, 7.6)
box(70, 22, 22, 7, "retrieve_knowledge\nBM25, 34 passages (MITRE, RFC,\nNmap, Zeek)", GREEN, 7.2)
box(97, 47.5, 21, 15.5, "Flow database\nlabel-free (no labels,\nIPs, times, payloads)\n\nBenign reference\n(training data only)",
    GREY, 7.4)
box(97, 26, 21, 17, "Scratchpad\nfull result of every tool\nby event ID EV-NNNN\n(read_scratchpad)\n\nModel sees a compact\n"
    "observation", ORANGE, 7.4)
box(30, 17, 32, 11, "Structured answer\ndecision · suspected class · severity\nmodel prediction · TreeSHAP · observed "
    "behaviour\njustification with passage citations\nalternatives · uncertainty · response", BLUE, 7.4)
box(1, 17, 24, 11, "Validator (deterministic)\nschema · required tools\nevidence IDs resolve · passages match\n"
    "SHAP & prediction values match\nturns a failing answer back\nwith the IDs to cite", RED, 7.0)
box(1, 2, 37, 10, "Outputs per investigation\nresponse.json · report.md · validation.json\ntrace.json (every call, "
    "result, text sent)\ninvestigation.json · checkpoint-N.json", GREY, 7.4)
box(43, 2, 33, 10, "Session record + hardware monitor\nsettings, SHA-256 of inputs, git commit\nCPU, RAM, temperature; "
    "energy:\nRAPL (measured) or CodeCarbon (modelled)", GREY, 7.4)
box(81, 2, 37, 14, "Evaluator only (never read by the system)\nlabels · case selection (20 + diagnostic)\nscore.py: "
    "accuracy, macro F1, FPR, coverage\nfaithfulness.py: F1 drafts, F2 reasoning→action,\nF3 TreeSHAP erasure; "
    "manual audit (support)", RED, 7.2)

arrow(23, 57, 30, 57)
for y in (59.5, 51, 42.5, 34, 25.5):
    arrow(62, 55 if y > 45 else 50, 70, y, both=True)
ax.text(66, 64.5, "call → compact result + EV-ID", ha="center", fontsize=7, style="italic")
arrow(92, 59.5, 97, 57, both=True)
arrow(92, 51, 97, 52, both=True)
for y in (59, 50.5, 42, 33.5, 25):
    arrow(92, y - 0.5, 97, 34.5 if y < 45 else 38)
arrow(46, 47, 46, 43, both=True)
arrow(46, 33, 46, 28)
arrow(30, 21, 25, 21)
arrow(25, 25, 30, 25)
arrow(13, 17, 13, 12)
ax.set_title("Figure 1. Architecture: a local ReAct agent whose claims cite tool results, checked by a deterministic "
             "validator", fontsize=10)
out = Path(__file__).with_name("architecture.png")
fig.savefig(out, dpi=200, bbox_inches="tight")
print(out)
