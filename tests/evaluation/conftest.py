"""Fabricated labels, predictions and run folders for the evaluation tests (no model, no detector)."""
import json
from pathlib import Path

from detector.config import CLASSES
from detector.io import write_json


def labels_and_preds(per_class=10, hard=6, dev=3, low=(0.05, 0.1, 0.3, 0.4), short=None):
    """Test cases per class (one class can be `short` with 5), hard cases and dev cases; four low margins."""
    labels, preds = [], []

    def add(cls, pool, margin=0.9):
        cid = f"case-{len(labels) + 1:06d}"
        scores = {c: 0.0 for c in CLASSES}
        scores[cls] = (1 + margin) / 2
        scores[next(c for c in CLASSES if c != cls)] = (1 - margin) / 2
        labels.append({"case_id": cid, "true_class": cls, "pool": pool})
        preds.append({"case_id": cid, "predicted_class": cls, "class_scores": scores, "model_id": "m"})

    margins = iter(low)
    for cls in CLASSES:
        for i in range(5 if cls == short else per_class):
            add(cls, "test", next(margins, 0.9) if i == 3 else 0.9)
    for _ in range(hard):
        add("ftp_bruteforce", "hard_case_ftp_6969", 0.95)
    for cls in CLASSES:
        for i in range(dev):
            add(cls, "dev", 0.15 if i == 0 else 0.9)
    return labels, preds


def claim(text, *eids, passages=()):
    c = {"claim": text, "evidence_ids": list(eids)}
    if passages:
        c["passage_ids"] = list(passages)
    return c


def fake_assessment(run_id, cid, decision, *, observed=(), model=(), security=(), uncertainty=(), unsupported=(),
                    authored_by="model", status="completed", certainty="medium"):
    return {"investigation_id": f"{run_id}-{cid}", "case_id": cid, "config": "efficient", "decision": decision,
            "certainty": certainty, "certainty_reason": "r", "status": status, "stop_reason": None,
            "authored_by": authored_by, "detector": None, "rerun": "x",
            "validation": {"status": "fail" if unsupported else "pass", "errors": [], "warnings": [],
                           "unsupported": [list(u) for u in unsupported]},
            "justification": {"observed_behaviour": list(observed),
                              "model_evidence": {"explained_class": None, "output_scale": "probability",
                                                 "claims": list(model)},
                              "security_interpretation": list(security), "uncertainty": list(uncertainty)},
            "budgets_used": {"tool_calls": 2, "model_calls": 3, "prompt_tokens": 100, "completion_tokens": 50,
                             "seconds": 1.0}}


def tool_event(run_id, cid, eid, status="ok", injected=False, tool="search_knowledge"):
    result = {"query": "q", "results": []} if status == "ok" else {"error": "synthetic failure"}
    return {"run_id": run_id, "investigation_id": f"{run_id}-{cid}", "call_id": "C1", "step": 1, "type": "tool",
            "caller": "model", "tool": tool, "arguments": {"query": "q"}, "timestamp": "t", "status": status,
            "duration_ms": 1.0, "evidence_id": eid, "result": result, "tokens": None, "injected": injected}


def write_run(root: Path, run_id: str, assessments: list[dict], events: list[dict], seconds=(1.0, 3.0)) -> Path:
    run = root / run_id
    (run / "assessments").mkdir(parents=True)
    for a in assessments:
        write_json(run / "assessments" / f"{a['investigation_id']}.json", a)
    with open(run / "traces.jsonl", "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    secs = list(seconds) * len(assessments)
    write_json(run / "run_summary.json", {
        "run_id": run_id, "config_name": "efficient", "n_cases": len(assessments), "peak_rss_mb": 2048.0,
        "energy_mode": "estimate", "energy_kwh_total": 0.004, "codecarbon_version": "3.3.3",
        "investigations": [{"investigation_id": a["investigation_id"], "case_id": a["case_id"], "status": a["status"],
                            "decision": a["decision"], "seconds": secs[i], "prompt_tokens": 100,
                            "completion_tokens": 50, "model_calls": 3, "tool_calls": 2, "energy_kwh": 0.001,
                            "error": None} for i, a in enumerate(assessments)]})
    return run
