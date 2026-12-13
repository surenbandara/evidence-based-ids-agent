"""Score finished runs against the labels, and write the manual-audit sheets (spec 9.3, 9.4).

    python -m evaluation.evaluate --run runs/<id> [--run ...] --labels artifacts/evaluator/labels.jsonl \
        --cases eval/cases.json --predictions artifacts/detector/predictions.jsonl --out eval [--audit <run_id>=<n> ...]

Writes eval/metrics_<run_id>.json and eval/results.md. --audit writes eval/audit_claims_<run_id>.csv and
eval/audit_investigations_<run_id>.csv for the author to fill in; an existing sheet is never rewritten.
No language model judges anything here.
"""
import argparse
import csv
import json
import math
import statistics
import sys
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.metrics import f1_score

from agent.observations import render_observation
from agent.trace import read_trace
from detector.config import CLASSES
from detector.io import read_jsonl, write_json

SECTIONS = ("observed_behaviour", "model_evidence", "security_interpretation", "uncertainty")
ABSTAIN = "insufficient_evidence"
NO_ASSESSMENT = "none"  # a case that crashed: never correct, not an abstention
ATTACKS = tuple(c for c in CLASSES if c != "benign")
MANUAL_VALUES = ("yes", "partly", "no")


def claims_of(assessment: dict):
    """(section, index, claim) for every claim, in report order."""
    j = assessment["justification"]
    for section in SECTIONS:
        items = j["model_evidence"]["claims"] if section == "model_evidence" else j[section]
        for i, c in enumerate(items):
            yield section, i, c


def _load(run_dir: Path):
    run_dir = Path(run_dir)
    assessments = {}
    for path in sorted((run_dir / "assessments").glob("*.json")):
        a = json.loads(path.read_text())
        assessments[a["case_id"]] = a
    trace = run_dir / "traces.jsonl"
    events = read_trace(trace) if trace.exists() else []
    summary_path = run_dir / "run_summary.json"
    summary = json.loads(summary_path.read_text()) if summary_path.exists() else None
    return assessments, events, summary


def _records(assessments: dict, summary: dict | None) -> dict[str, dict]:
    """One record per case in the run: its assessment, or a stand-in for a case that crashed."""
    records = {cid: {"case_id": cid, "investigation_id": a["investigation_id"], "decision": a["decision"],
                     "status": a["status"], "assessment": a}
               for cid, a in assessments.items()}
    for entry in (summary or {}).get("investigations", []):
        if entry["case_id"] not in records:
            records[entry["case_id"]] = {"case_id": entry["case_id"], "investigation_id": entry["investigation_id"],
                                         "decision": NO_ASSESSMENT, "status": entry["status"], "assessment": None}
    return records


def _rate(num: int, den: int) -> float | None:
    return num / den if den else None


def _quality(decisions: list[str], truths: list[str]) -> dict:
    n = len(decisions)
    correct = sum(d == t for d, t in zip(decisions, truths))
    decided = [(d, t) for d, t in zip(decisions, truths) if d not in (ABSTAIN, NO_ASSESSMENT)]
    benign = [d for d, t in zip(decisions, truths) if t == "benign"]
    return {"n": n, "accuracy": correct / n,
            "macro_f1": float(f1_score(truths, decisions, labels=list(CLASSES), average="macro", zero_division=0)),
            "selective_accuracy": _rate(sum(d == t for d, t in decided), len(decided)),
            "false_positive_rate": _rate(sum(d in ATTACKS for d in benign), len(benign)),
            "abstention_rate": sum(d == ABSTAIN for d in decisions) / n,
            "decision_counts": dict(Counter(decisions))}


def _process(records: list[dict], events: list[dict]) -> dict:
    iids = {r["investigation_id"] for r in records}
    tools = [e for e in events if e["type"] == "tool" and e["investigation_id"] in iids]
    real = [e for e in tools if not e.get("injected")]
    status = {(e["investigation_id"], e["evidence_id"]): e["status"] for e in tools}
    cited = resolved = n_claims = n_unsupported = 0
    for r in records:
        a = r["assessment"]
        if a is None or a["authored_by"] != "model":
            continue
        for section, _, c in claims_of(a):
            n_claims += 1
            for eid in c["evidence_ids"]:
                cited += 1
                s = status.get((a["investigation_id"], eid))
                resolved += s == "ok" or (s is not None and section == "uncertainty")
        n_unsupported += len((a.get("validation") or {}).get("unsupported", []))
    return {"tool_completion": _rate(sum(e["status"] == "ok" for e in tools), len(tools)),
            "tool_completion_excl_injected": _rate(sum(e["status"] == "ok" for e in real), len(real)),
            "evidence_resolution": _rate(resolved, cited),
            "unsupported_rate_auto": _rate(n_unsupported, n_claims)}


def _mean(values) -> float | None:
    values = [v for v in values if v is not None]
    return statistics.fmean(values) if values else None


def _efficiency(records: list[dict], summary: dict | None) -> dict:
    ids = {r["case_id"] for r in records}
    if summary:
        entries = [e for e in summary["investigations"] if e["case_id"] in ids]
    else:  # a folder written by agent.investigate: no energy or memory, budgets only
        entries = [{**r["assessment"]["budgets_used"], "energy_kwh": None} for r in records if r["assessment"]]
    seconds = [e["seconds"] for e in entries if e.get("seconds") is not None]
    return {"median_seconds": statistics.median(seconds) if seconds else None, "mean_seconds": _mean(seconds),
            **{f"mean_{k}": _mean(e.get(k) for e in entries)
               for k in ("prompt_tokens", "completion_tokens", "model_calls", "tool_calls")},
            "peak_rss_mb": summary["peak_rss_mb"] if summary else None,
            "energy_kwh_total": summary["energy_kwh_total"] if summary else None,
            "energy_kwh_per_case": _mean(e.get("energy_kwh") for e in entries),
            "energy_mode": summary["energy_mode"] if summary else None}


def score_run(run_dir: Path, labels: dict[str, str], cases: dict) -> dict:
    assessments, events, summary = _load(run_dir)
    records = _records(assessments, summary)
    main_ids = [c["case_id"] for c in cases["main"]]
    hard_ids = [c["case_id"] for c in cases["hard"]]
    scores = {}
    for name, ids in (("main", main_ids), ("hard", hard_ids), ("all", main_ids + hard_ids)):
        recs = [records[cid] for cid in ids if cid in records]
        if not recs:
            scores[name] = {"n": 0}
            continue
        scores[name] = {**_quality([r["decision"] for r in recs], [labels[r["case_id"]] for r in recs]),
                        "status_counts": dict(Counter(r["status"] for r in recs)),
                        **_process(recs, events), **_efficiency(recs, summary)}
    return scores


def detector_reference(predictions: list[dict], labels: dict[str, str], case_ids: list[str]) -> dict:
    by_id = {p["case_id"]: p["predicted_class"] for p in predictions}
    q = _quality([by_id[c] for c in case_ids], [labels[c] for c in case_ids])
    return {k: q[k] for k in ("n", "accuracy", "macro_f1", "false_positive_rate", "decision_counts")}


# ---- manual audit -------------------------------------------------------------------------------------------------

_CLAIM_FIELDS = ["investigation_id", "case_id", "section", "index", "claim", "evidence_ids", "passage_ids",
                 "evidence_excerpt", "validator_flag", "supported"]
_INV_FIELDS = ["investigation_id", "case_id", "decision", "certainty", "decision_reasonable",
               "uncertainty_appropriate"]


def _excerpt(eid: str, event: dict | None) -> str:
    if event is None:
        return f"{eid}: not in the trace"
    ok = event["status"] == "ok"
    return render_observation(eid, event["tool"], event["status"], event["result"] if ok else None,
                              None if ok else event["result"].get("error"), "compact")


def _pick_audit(cases: dict, available: set[str], n: int, seed: int) -> list[str]:
    rng = np.random.default_rng(seed)
    reasons = {c["case_id"]: c["reason"] for c in cases["main"] + cases["hard"]}
    main_ids = {c["case_id"] for c in cases["main"]}
    picked: list[str] = []

    def take(candidates, m):
        pool = sorted(c for c in set(candidates) & available if c not in picked)
        if len(pool) > m:
            pool = [pool[i] for i in sorted(rng.choice(len(pool), m, replace=False))]
        picked.extend(pool)

    quarter = math.ceil(n / 4)
    take([c for c, r in reasons.items() if r == "hard"], quarter)
    take([c for c, r in reasons.items() if r == "low_margin"], quarter)
    take(main_ids, n - len(picked))
    return sorted(picked)


def audit_sheets(run_dir: Path, cases: dict, n: int, seed: int, out_dir: Path) -> tuple[Path, Path]:
    run_dir, out_dir = Path(run_dir), Path(out_dir)
    run_id = run_dir.name
    claims_path = out_dir / f"audit_claims_{run_id}.csv"
    inv_path = out_dir / f"audit_investigations_{run_id}.csv"
    if claims_path.exists() and inv_path.exists():
        return claims_path, inv_path  # the author's filled-in sheets are never rewritten
    out_dir.mkdir(parents=True, exist_ok=True)
    assessments, events, _ = _load(run_dir)
    picked = _pick_audit(cases, set(assessments), n, seed)
    tool_events = {(e["investigation_id"], e["evidence_id"]): e for e in events if e["type"] == "tool"}
    claim_rows, inv_rows = [], []
    for cid in picked:
        a = assessments[cid]
        iid = a["investigation_id"]
        flagged = {tuple(u) for u in (a.get("validation") or {}).get("unsupported", [])}
        for section, i, c in claims_of(a):
            claim_rows.append({
                "investigation_id": iid, "case_id": cid, "section": section, "index": i, "claim": c["claim"],
                "evidence_ids": ";".join(c["evidence_ids"]), "passage_ids": ";".join(c.get("passage_ids", [])),
                "evidence_excerpt": "\n\n".join(_excerpt(e, tool_events.get((iid, e))) for e in c["evidence_ids"]),
                "validator_flag": "unsupported" if (section, i) in flagged else "", "supported": ""})
        inv_rows.append({"investigation_id": iid, "case_id": cid, "decision": a["decision"],
                         "certainty": a["certainty"], "decision_reasonable": "", "uncertainty_appropriate": ""})
    for path, fields, rows in ((claims_path, _CLAIM_FIELDS, claim_rows), (inv_path, _INV_FIELDS, inv_rows)):
        if not path.exists():
            with open(path, "x", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=fields)
                writer.writeheader()
                writer.writerows(rows)
    return claims_path, inv_path


def _filled(path: Path, column: str) -> list[str]:
    values = []
    with open(path, newline="") as f:
        for line, row in enumerate(csv.DictReader(f), start=2):
            v = (row.get(column) or "").strip().lower()
            if v and v not in MANUAL_VALUES:
                raise ValueError(f"{path}: line {line}: {column} must be yes, partly or no, not {v!r}")
            if v:
                values.append(v)
    return values


def manual_unsupported_rate(claims_csv: Path) -> dict | None:
    values = _filled(claims_csv, "supported")
    if not values:
        return None
    return {"audited": len(values), "no": values.count("no"), "partly": values.count("partly"),
            "rate": values.count("no") / len(values)}


def manual_investigations(inv_csv: Path) -> dict | None:
    reasonable, appropriate = _filled(inv_csv, "decision_reasonable"), _filled(inv_csv, "uncertainty_appropriate")
    if not reasonable and not appropriate:
        return None
    return {"decision_reasonable": dict(Counter(reasonable)), "uncertainty_appropriate": dict(Counter(appropriate))}


# ---- results ------------------------------------------------------------------------------------------------------

def _f(x, digits: int = 3) -> str:
    return "–" if x is None else f"{x:.{digits}f}"


def results_markdown(scores: dict[str, dict], reference: dict, manual: dict) -> str:
    out = ["# Evaluation results", "",
           "Main set: 24 stratified test cases plus 4 low-margin test cases. Hard set: hard_case_ftp_6969. "
           "`insufficient_evidence` is never counted as correct.", "",
           "## Quality, main set", "",
           "| Run | n | Accuracy | Macro F1 | Selective accuracy | False-positive rate | Abstention | "
           "Tool completion | Tool completion (excl. injected) | Evidence resolution | Unsupported (auto) | "
           "Unsupported (manual) |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for run, s in scores.items():
        m = s["main"]
        if not m["n"]:
            continue
        man = (manual.get(run) or {}).get("rate")
        out.append(f"| {run} | {m['n']} | {_f(m['accuracy'])} | {_f(m['macro_f1'])} | {_f(m['selective_accuracy'])} | "
                   f"{_f(m['false_positive_rate'])} | {_f(m['abstention_rate'])} | {_f(m['tool_completion'])} | "
                   f"{_f(m['tool_completion_excl_injected'])} | {_f(m['evidence_resolution'])} | "
                   f"{_f(m['unsupported_rate_auto'])} | {_f(man)} |")
    out.append(f"| Detector alone | {reference['n']} | {_f(reference['accuracy'])} | {_f(reference['macro_f1'])} | – | "
               f"{_f(reference['false_positive_rate'])} | – | – | – | – | – | – |")

    out += ["", "## Hard set: decisions", "",
            "Labelled ftp_bruteforce; the flow itself shows only a refused probe, so port_scan or "
            "insufficient_evidence are defensible.", "",
            "| Run | n | " + " | ".join(CLASSES) + f" | {ABSTAIN} | no assessment |",
            "|---|---|" + "---|" * (len(CLASSES) + 2)]
    for run, s in scores.items():
        h = s["hard"]
        if h["n"]:
            counts = h["decision_counts"]
            out.append(f"| {run} | {h['n']} | " + " | ".join(str(counts.get(c, 0)) for c in CLASSES)
                       + f" | {counts.get(ABSTAIN, 0)} | {counts.get(NO_ASSESSMENT, 0)} |")

    out += ["", "## Status, all cases", "", "| Run | completed | budget_exhausted | agent_error | harness_error |",
            "|---|---|---|---|---|"]
    for run, s in scores.items():
        c = s["all"].get("status_counts", {})
        out.append(f"| {run} | " + " | ".join(str(c.get(k, 0)) for k in
                                              ("completed", "budget_exhausted", "agent_error", "harness_error")) + " |")

    out += ["", "## Efficiency, all cases in each run", "",
            "| Run | n | Median s | Mean s | Prompt tokens | Completion tokens | Model calls | Tool calls | "
            "Peak memory (MB) | Energy per case (kWh) | Energy total (kWh) | Energy mode |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for run, s in scores.items():
        a = s["all"]
        if a["n"]:
            out.append(f"| {run} | {a['n']} | {_f(a['median_seconds'], 1)} | {_f(a['mean_seconds'], 1)} | "
                       f"{_f(a['mean_prompt_tokens'], 0)} | {_f(a['mean_completion_tokens'], 0)} | "
                       f"{_f(a['mean_model_calls'], 1)} | {_f(a['mean_tool_calls'], 1)} | {_f(a['peak_rss_mb'], 0)} | "
                       f"{_f(a['energy_kwh_per_case'], 6)} | {_f(a['energy_kwh_total'], 6)} | "
                       f"{a['energy_mode'] or '–'} |")

    out += ["", "## Manual audit", "", "Filled in by the author; no language model judges anything.", "",
            "| Run | Claims audited | Unsupported (no) | Partly | Unsupported rate | Decision reasonable | "
            "Uncertainty appropriate |", "|---|---|---|---|---|---|---|"]
    for run in scores:
        m = manual.get(run)
        if not m:
            out.append(f"| {run} | not audited | – | – | – | – | – |")
            continue
        inv = m.get("investigations") or {}
        dr, ua = inv.get("decision_reasonable", {}), inv.get("uncertainty_appropriate", {})
        out.append(f"| {run} | {m['audited']} | {m['no']} | {m['partly']} | {_f(m['rate'])} | "
                   f"{dr.get('yes', 0)}/{sum(dr.values())} | {ua.get('yes', 0)}/{sum(ua.values())} |")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evaluation.evaluate", description=__doc__.splitlines()[0])
    parser.add_argument("--run", action="append", required=True, type=Path)
    parser.add_argument("--labels", required=True, type=Path)
    parser.add_argument("--cases", required=True, type=Path)
    parser.add_argument("--predictions", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--audit", action="append", default=[], metavar="RUN_ID=N")
    args = parser.parse_args(argv)
    labels = {lab["case_id"]: lab["true_class"] for lab in read_jsonl(args.labels)}
    cases = json.loads(args.cases.read_text())
    runs = {r.name: r for r in args.run}
    args.out.mkdir(parents=True, exist_ok=True)

    for spec in args.audit:
        run_id, _, n = spec.partition("=")
        if run_id not in runs or not n.isdigit():
            parser.error(f"--audit {spec!r}: expected RUN_ID=N with RUN_ID one of {', '.join(runs)}")
        claims, invs = audit_sheets(runs[run_id], cases, int(n), cases["seed"], args.out)
        print(f"audit sheets: {claims}, {invs}")

    scores, manual = {}, {}
    for run_id, run in runs.items():
        scores[run_id] = score_run(run, labels, cases)
        claims, invs = args.out / f"audit_claims_{run_id}.csv", args.out / f"audit_investigations_{run_id}.csv"
        m = manual_unsupported_rate(claims) if claims.exists() else None
        inv = manual_investigations(invs) if invs.exists() else None
        manual[run_id] = None if m is None and inv is None else {**(m or {"audited": 0, "no": 0, "partly": 0,
                                                                          "rate": None}), "investigations": inv}
        write_json(args.out / f"metrics_{run_id}.json", {**scores[run_id], "manual": manual[run_id]})
    reference = detector_reference(read_jsonl(args.predictions), labels, [c["case_id"] for c in cases["main"]])
    (args.out / "results.md").write_text(results_markdown(scores, reference, manual))
    print(f"metrics: {', '.join(str(args.out / f'metrics_{r}.json') for r in runs)}; results: {args.out / 'results.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
