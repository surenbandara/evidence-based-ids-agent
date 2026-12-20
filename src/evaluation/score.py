"""Score the 20 evaluation investigations (Part 4.1) and summarise their resource use (Part 4.2).

    python -m evaluation.score --name baseline RUN_DIR... [--audit audit.json]
    python -m evaluation.score --compare artifacts/evaluator/scores-baseline.json artifacts/evaluator/scores-improved.json

The true classes come from the selection file (artifacts/evaluator/evaluation_cases.json, evaluator only). They are
read here, after the runs, and never by the agent. The scores go to artifacts/evaluator/scores-<name>.json; the printed
summary holds aggregates only.

How undecided cases are counted (the author's choice): an investigation's predicted class is its decision (benign, or
the suspected attack class). An insufficient_evidence decision, an incomplete or failed investigation, and a case with
no run all count as "insufficient_evidence", which matches no true class, so the strict (verified) accuracy and macro
F1 do not credit them. Incomplete means a validation check failed, not that the decision is wrong. Coverage,
abstention and incomplete rates are reported beside them, with the accuracy on decided cases only.
Decision accuracy (decision_only) reads the decision the agent stated, whatever the investigation's status: from
evaluation run 3 the first answer is final, and an answer that fails validation keeps its decision, marked unverified.
Diagnostic runs (investigation.json "diagnostic" set) are left out of the scores and listed apart.
"""
import argparse
import json
import math
import statistics
from pathlib import Path

CLASSES = ("benign", "syn_flood", "port_scan", "ftp_bruteforce")
UNDECIDED = "insufficient_evidence"
RESOURCE_MEASURES = ("seconds", "prepare_s", "tokens_in", "tokens_out", "model_calls", "tool_calls")


def predicted_class(response: dict, require_complete: bool = True) -> str:
    """benign, an attack class, attack_unspecified (an attack with no class), or insufficient_evidence. With
    require_complete (the strict score) an investigation that is not completed counts as insufficient_evidence."""
    a = response.get("assessment") or {}
    if (require_complete and response.get("status") != "completed") or a.get("decision") not in ("benign", "attack"):
        return UNDECIDED
    if a["decision"] == "benign":
        return "benign"
    return a.get("suspected_class") if a.get("suspected_class") in CLASSES[1:] else "attack_unspecified"


def _json(path: Path):
    return json.loads(path.read_text()) if path.is_file() else None


def load_run(folder: Path) -> dict:
    """One investigation folder, reduced to what scoring and the resource table need."""
    folder = Path(folder)
    response, validation = _json(folder / "response.json") or {}, _json(folder / "validation.json") or {}
    inv = _json(folder / "investigation.json") or {}
    trace = _json(folder / "trace.json") or []
    hw = _json(folder / "hardware" / "summary.json")
    evidence = validation.get("evidence_validation") or {}
    prepare = [r.get("duration_ms", 0.0) for r in trace if r.get("type") == "step" and r.get("name") == "prepare"]
    energy = (hw or {}).get("energy") or {}
    return {"investigation_id": inv.get("investigation_id") or folder.name,
            "case_id": response.get("case_id") or inv.get("case_id"),
            "status": response.get("status") or inv.get("status"),
            "predicted": predicted_class(response),
            "stated": predicted_class(response, require_complete=False),
            "diagnostic": inv.get("diagnostic"),
            "tools_complete": bool((validation.get("tool_validation") or {}).get("passed")),
            "structurally_valid": bool(validation.get("structurally_valid")),
            "refs": (evidence.get("total_references", 0), evidence.get("resolved_references", 0)),
            "resources": {**(inv.get("resources") or {}), "prepare_s": sum(prepare) / 1000},
            "peak_rss_gib": ((hw or {}).get("proc_rss_gib") or {}).get("max"),
            "energy_j": energy.get("total_j"),
            "energy_method": energy.get("cpu")}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for k successes in n."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    centre, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (centre - half) / (1 + z * z / n)), min(1.0, (centre + half) / (1 + z * z / n))


def _pick(cases: list[dict], runs: list[dict]) -> tuple[dict, list[str], list[str]]:
    """The latest standard run of each case (folders sort by time), the replaced runs and the diagnostic runs."""
    wanted = {c["case_id"] for c in cases}
    chosen, replaced, diagnostic = {}, [], []
    for r in sorted(runs, key=lambda r: r["investigation_id"]):
        if r["diagnostic"]:
            diagnostic.append(r["investigation_id"])
        elif r["case_id"] in wanted:
            if r["case_id"] in chosen:
                replaced.append(chosen[r["case_id"]]["investigation_id"])
            chosen[r["case_id"]] = r
    return chosen, replaced, diagnostic


def _class_metrics(true: list[str], pred: list[str]) -> dict:
    """Accuracy (with its Wilson interval), per-class and macro F1, false-positive rate, coverage, decided-case
    accuracy and the confusion counts, for one way of reading each case's predicted class."""
    n = len(true)
    correct = sum(t == p for t, p in zip(true, pred))
    f1 = {}
    for c in CLASSES:
        tp = sum(t == c and p == c for t, p in zip(true, pred))
        fp = sum(t != c and p == c for t, p in zip(true, pred))
        fn = sum(t == c and p != c for t, p in zip(true, pred))
        f1[c] = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0
    benign = [p for t, p in zip(true, pred) if t == "benign"]
    decided = [(t, p) for t, p in zip(true, pred) if p != UNDECIDED]
    confusion: dict[str, dict[str, int]] = {}
    for t, p in zip(true, pred):
        confusion.setdefault(t, {})
        confusion[t][p] = confusion[t].get(p, 0) + 1
    return {"correct": correct, "accuracy": correct / n if n else 0.0, "accuracy_ci95": wilson(correct, n),
            "macro_f1": sum(f1.values()) / len(CLASSES), "per_class_f1": f1,
            "false_positive_rate": (sum(p not in ("benign", UNDECIDED) for p in benign) / len(benign)) if benign
            else None,
            "coverage": len(decided) / n if n else 0.0,
            "decided_accuracy": (sum(t == p for t, p in decided) / len(decided)) if decided else None,
            "confusion": confusion}


def score(cases: list[dict], runs: list[dict], audit: list[dict] | None = None) -> dict:
    chosen, replaced, diagnostic = _pick(cases, runs)
    n = len(cases)
    true = [c["true_class"] for c in cases]
    pred = [chosen[c["case_id"]]["predicted"] if c["case_id"] in chosen else UNDECIDED for c in cases]
    stated = [chosen[c["case_id"]]["stated"] if c["case_id"] in chosen else UNDECIDED for c in cases]
    strict = _class_metrics(true, pred)
    scored = [chosen[c["case_id"]] for c in cases if c["case_id"] in chosen]
    abstained = sum(r["predicted"] == UNDECIDED and r["status"] == "completed" for r in scored)
    total_refs, resolved = sum(r["refs"][0] for r in scored), sum(r["refs"][1] for r in scored)
    checked = sum(a["claims_checked"] for a in audit or [])
    return {
        "n": n, **{k: v for k, v in strict.items() if k != "confusion"},
        "abstention_rate": abstained / n if n else 0.0,
        "incomplete_rate": sum(r["status"] != "completed" for r in scored) / n if n else 0.0,
        "decision_only": _class_metrics(true, stated),
        "tool_completion_rate": sum(r["tools_complete"] for r in scored) / n if n else 0.0,
        "structurally_valid_rate": sum(r["structurally_valid"] for r in scored) / n if n else 0.0,
        "evidence_resolution": resolved / total_refs if total_refs else None,
        "unsupported_claim_rate": (sum(a["unsupported"] for a in audit) / checked) if audit and checked else None,
        "confusion": strict["confusion"],
        "missing_runs": [c["case_id"] for c in cases if c["case_id"] not in chosen],
        "replaced_runs": replaced, "diagnostic_runs": diagnostic,
        "runs": {c["case_id"]: chosen[c["case_id"]]["investigation_id"] for c in cases if c["case_id"] in chosen},
    }


def _stats(values: list[float]) -> dict | None:
    if not values:
        return None
    return {"mean": statistics.fmean(values), "sd": statistics.stdev(values) if len(values) > 1 else 0.0,
            "median": statistics.median(values), "min": min(values), "max": max(values), "total": sum(values)}


def resources(runs: list[dict]) -> dict:
    """Part 4.2: per-investigation time, tokens, calls, peak memory and energy, over the standard runs given."""
    runs = [r for r in runs if not r["diagnostic"]]
    out = {"n": len(runs)}
    for m in RESOURCE_MEASURES:
        out[m] = _stats([float(r["resources"][m]) for r in runs if r["resources"].get(m) is not None])
    out["peak_rss_gib"] = _stats([r["peak_rss_gib"] for r in runs if r["peak_rss_gib"] is not None])
    out["energy_j"] = _stats([r["energy_j"] for r in runs if r["energy_j"] is not None])
    out["energy_methods"] = sorted({r["energy_method"] for r in runs if r["energy_method"]})
    states: dict[str, int] = {}
    for r in runs:
        s = r["resources"].get("system_prompt")
        states[s] = states.get(s, 0) + 1
    out["system_prompt"] = states
    return out


def compare(baseline: dict, improved: dict, measures=RESOURCE_MEASURES + ("peak_rss_gib", "energy_j")) -> list:
    """(measure, baseline mean, improved mean, relative change) for each measure both recorded."""
    rows = []
    for m in measures:
        b, i = baseline.get(m), improved.get(m)
        if b and i:
            rows.append((m, b["mean"], i["mean"], (i["mean"] - b["mean"]) / b["mean"] if b["mean"] else 0.0))
    return rows


def main() -> None:
    p = argparse.ArgumentParser(description="Score evaluation investigations, or compare two scored configurations.")
    p.add_argument("runs", nargs="*", type=Path, help="investigation folders (runs/investigations/INV-...)")
    p.add_argument("--name", help="configuration name, e.g. baseline or improved")
    p.add_argument("--cases", type=Path, default=Path("artifacts/evaluator/evaluation_cases.json"))
    p.add_argument("--audit", type=Path, help="manual audit: [{investigation_id, claims_checked, unsupported}]")
    p.add_argument("--compare", nargs=2, type=Path, metavar=("BASELINE", "IMPROVED"))
    a = p.parse_args()
    if a.compare:
        base, better = (json.loads(f.read_text())["resources"] for f in a.compare)
        print("| measure | baseline (mean) | improved (mean) | change |\n|---|---|---|---|")
        for m, b, i, change in compare(base, better):
            print(f"| {m} | {b:.4g} | {i:.4g} | {change:+.1%} |")
        return
    if not a.name or not a.runs:
        p.error("give --name and the investigation folders, or --compare")
    cases = json.loads(a.cases.read_text())["slots"]
    runs = [load_run(f) for f in a.runs]
    audit = json.loads(a.audit.read_text()) if a.audit else None
    result = {"name": a.name, "scores": score(cases, runs, audit), "resources": resources(runs)}
    out = a.cases.parent / f"scores-{a.name}.json"
    out.write_text(json.dumps(result, indent=1))
    s = result["scores"]
    low, high = s["accuracy_ci95"]
    d = s["decision_only"]
    print(f"{a.name}: {s['correct']}/{s['n']} correct, accuracy {s['accuracy']:.1%} (95% CI {low:.1%}-{high:.1%}), "
          f"macro F1 {s['macro_f1']:.3f}, coverage {s['coverage']:.1%}; decision accuracy {d['correct']}/{s['n']} "
          f"({d['accuracy']:.1%}), decision macro F1 {d['macro_f1']:.3f}; tools complete "
          f"{s['tool_completion_rate']:.1%}; missing runs: {len(s['missing_runs'])} -> {out} (evaluator only)")


if __name__ == "__main__":
    main()
