"""Automatic faithfulness measures for the evaluation (Part 4.1), following Jacovi and Goldberg (2020).

Jacovi and Goldberg separate faithfulness (how accurately an explanation reflects the real reasoning process) from
plausibility (how convincing it is to people). They ask that faithfulness be evaluated without human judgement of
the explanation and without gold labels, and graded rather than judged yes or no. The manual audit measures
plausibility and support; these measures are the automatic, graded part, computed from the traces and the detector:

- F1, answer to evidence: the validator checks that every cited event ID is a real result of the investigation and
  that quoted predictions and TreeSHAP values match it. In evaluation runs 1 and 2 an answer that failed was turned
  back, and answer_drafts() counts how often and why; from run 3 the first answer is final (the user's decision), so
  F1 is the validator's result on it (validation.json), and answer_drafts() finds one draft per investigation.
- F2, reasoning to action (reasoning_action): does the reply's stated next step, in its plan and in the
  forward-looking sentences of its reasoning, name the action it actually took? This is a keyword heuristic.
- F3, TreeSHAP to detector (erasure): local accuracy (base value + all SHAP values = the score; Lundberg et al., 2020),
  and erasure tests in the sense of comprehensiveness and sufficiency (DeYoung et al., cited by Jacovi and Goldberg,
  2020). The top-k columns by |SHAP| are replaced by the benign reference (medians and most common values), and the
  drop in the predicted class's score is compared with erasing k random columns. These test the explanation tool
  against the detector; they do not use the LLM.

    python -m evaluation.faithfulness --name baseline RUN_DIR...   -> artifacts/evaluation/faithfulness-<name>.json
"""
import argparse
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd

# keywords that name each action in free text (the model writes "inspect its traffic" as often as "inspect_traffic")
ACTION_WORDS = {
    "query_flows": ("query_flows", "query"),
    "inspect_traffic": ("inspect_traffic", "inspect"),
    "run_detector": ("run_detector", "detector"),
    "explain_prediction": ("explain_prediction", "treeshap", "shap"),
    "retrieve_knowledge": ("retrieve_knowledge", "knowledge", "literature", "security sources"),
    "read_scratchpad": ("read_scratchpad", "scratchpad"),
    "tool_guide": ("tool_guide", "guide"),
    "answer": ("answer", "conclude", "conclusion"),
}
_FORWARD = re.compile(r"\b(next step|next,|then|i will|i'll|i need to|need to|i should|let me|now,? i|finally)\b",
                      re.IGNORECASE)


def _named(text: str) -> set[str]:
    low = text.lower()
    return {a for a, words in ACTION_WORDS.items() if any(re.search(rf"\b{re.escape(w)}", low) for w in words)}


def stated_next(reasoning: str) -> set[str]:
    """The actions named in the reasoning's forward-looking sentences (what it says it will do)."""
    out: set[str] = set()
    for sentence in re.split(r"(?<=[.!?])\s+", reasoning or ""):
        if _FORWARD.search(sentence):
            out |= _named(sentence)
    return out


def _replies(trace: list[dict]):
    """(event, parsed reply) for each accepted model reply that took an action or answered."""
    for e in trace:
        if e.get("type") == "event" and e.get("kind") == "model" and e.get("name") in ("action", "answer") \
                and e.get("status") == "ok":
            try:
                reply = json.loads(e["result"])
            except (TypeError, ValueError):
                continue
            if isinstance(reply, dict) and reply.get("action"):
                yield e, reply


def reasoning_action(trace: list[dict]) -> dict:
    """F2: how often a reply's plan and its reasoning's stated next step name the action it took."""
    r = {"replies": 0, "plan_checked": 0, "plan_agree": 0, "reasoning_checked": 0, "reasoning_agree": 0,
         "mismatches": []}
    for e, reply in _replies(trace):
        r["replies"] += 1
        action = reply["action"]
        plan = reply.get("plan")
        if isinstance(plan, list):
            first = _named(plan[0]) if plan else set()
            if not plan or first:
                r["plan_checked"] += 1
                agree = (action == "answer") if not plan else action in first
                r["plan_agree"] += agree
                if not agree:
                    r["mismatches"].append({"event_id": e["event_id"], "action": action, "check": "plan",
                                            "stated": sorted(first)})
        stated = stated_next(reply.get("reasoning") or reply.get("thought") or "")
        if stated:
            r["reasoning_checked"] += 1
            agree = action in stated
            r["reasoning_agree"] += agree
            if not agree:
                r["mismatches"].append({"event_id": e["event_id"], "action": action, "check": "reasoning",
                                        "stated": sorted(stated)})
    return r


_REASONS = (("missing_tools", ("missing tools", "none yet from")), ("value_mismatch", ("does not match", "differs from")),
            ("empty_section", ("definitive decision requires",)), ("missing_citation", ("cite", "cites")),
            ("malformed", ("not a json", "unknown action")))


def _what_was_wrong(error: str) -> str:
    """The error part of a rejection, without its fixes and its list of citable results (every validation rejection
    ends with "Results you can cite", which is not a reason)."""
    low = error.lower()
    for tail in (". to fix:", "results you can cite", "these tools are available"):
        low = low.split(tail, 1)[0]
    return low


def answer_drafts(trace: list[dict]) -> dict:
    """F1 drafts: answers the model wrote, how many were turned back, and why (a draft may have several reasons).
    Answers were turned back only in evaluation runs 1 and 2."""
    d = {"drafts": 0, "accepted": 0, "kept_not_valid": 0, "rejected": 0, "reasons": {}}
    for e in trace:
        if e.get("type") != "event" or e.get("kind") != "model" or e.get("status") not in ("ok", "rejected"):
            continue
        try:
            action = json.loads(e["result"]).get("action")
        except (TypeError, ValueError, AttributeError):
            action = None
        if action != "answer":
            continue
        d["drafts"] += 1
        if e["status"] == "ok":
            # run 2: after its retry the model's last answer was kept and validation marked it not valid
            d["kept_not_valid" if (e.get("summary") or {}).get("not_valid") else "accepted"] += 1
            continue
        d["rejected"] += 1
        low = _what_was_wrong(e.get("error") or "")
        for reason, words in _REASONS:
            if any(w in low for w in words):
                d["reasons"][reason] = d["reasons"].get(reason, 0) + 1
    return d


def reference_vector(encoder, reference: dict) -> np.ndarray:
    """The benign reference flow in the detector's feature space: numeric medians (p50) and the most common
    protocol, service, connection state, history and port range of benign training traffic."""
    from detector.features import HTTP_SUMMARY, NUMERIC, PORT_RANGE_VALUES
    cat, num = reference["categorical"], reference["numeric"]
    mode = {c: max(cat[c], key=cat[c].get) for c in cat}
    row = {c: num.get(c, {}).get("p50", 0.0) for c in NUMERIC + HTTP_SUMMARY}
    row.update(proto=mode["proto"], service=mode["service"], conn_state=mode["conn_state"], history=mode["history"],
               dst_port=0)
    vec = encoder.transform(pd.DataFrame([row])).iloc[0].to_numpy(dtype=float)
    names = encoder.feature_names
    for name, pcts in num.items():
        if name in names:
            vec[names.index(name)] = pcts["p50"]
    for v in PORT_RANGE_VALUES:
        vec[names.index(f"dst_port_range={v}")] = float(v == mode["dst_port_range"])
    return vec


def erasure(detector, tool, flows: list[dict], reference: dict, ks=(1, 3, 5), draws: int = 20,
            seed: int = 0) -> list[dict]:
    """F3 for each flow: local accuracy, and the predicted-class score drop when the top-k columns by |SHAP| are
    replaced by the benign reference (comprehensiveness), when all but the top-k are (sufficiency), and when k
    random columns are (the mean over draws, the baseline comprehensiveness should beat)."""
    names = detector.encoder.feature_names
    X = detector.encoder.transform(pd.DataFrame(flows)).to_numpy(dtype=float)
    R = reference_vector(detector.encoder, reference)
    G = tool.grouping.astype(bool)  # features x columns
    n = G.shape[1]
    values = np.asarray(tool.explainer.shap_values(pd.DataFrame(X, columns=names), check_additivity=False))
    proba = lambda rows: detector.model.predict_proba(pd.DataFrame(np.atleast_2d(rows), columns=names))  # noqa: E731
    p = proba(X)
    ref_p = proba(R)[0]
    rng = np.random.default_rng(seed)

    def erased(x, cols):
        y = x.copy()
        mask = G[:, list(cols)].any(axis=1) if len(cols) else np.zeros(len(names), dtype=bool)
        y[mask] = R[mask]
        return y

    out = []
    for i, flow in enumerate(flows):
        k_cls = int(np.argmax(p[i]))
        score = float(p[i, k_cls])
        by_column = values[i, :, k_cls] @ tool.grouping
        order = np.argsort(-np.abs(by_column), kind="stable")
        base = float(np.atleast_1d(tool.explainer.expected_value)[k_cls])
        row = {"flow_id": flow.get("flow_id"), "class": detector.classes[k_cls], "score": score, "base_value": base,
               "local_accuracy_error": abs(base + float(by_column.sum()) - score),
               "top_columns": [tool.columns[j] for j in order[:max(ks)]], "reference_score": float(ref_p[k_cls]),
               "comprehensiveness": {}, "sufficiency": {}, "random_comprehensiveness": {}}
        for k in ks:
            k = min(k, n)
            row["comprehensiveness"][str(k)] = score - float(proba(erased(X[i], order[:k]))[0, k_cls])
            row["sufficiency"][str(k)] = score - float(proba(erased(X[i], order[k:]))[0, k_cls])
            drops = [score - float(proba(erased(X[i], rng.choice(n, size=k, replace=False)))[0, k_cls])
                     for _ in range(draws)]
            row["random_comprehensiveness"][str(k)] = float(np.mean(drops))
        out.append(row)
    return out


def _mean(rows: list[dict], key: str) -> dict:
    ks = rows[0][key].keys() if rows else []
    return {k: float(np.mean([r[key][k] for r in rows])) for k in ks}


def main() -> None:
    from system.config import ROOT, load_config
    from system.detector_tool import Detector
    from system.explain_tool import TreeShap
    from system.query_tool import FlowQuery
    p = argparse.ArgumentParser(description="Automatic faithfulness measures (F1 drafts, F2, F3) for investigations.")
    p.add_argument("runs", nargs="+", type=Path, help="investigation folders (runs/investigations/INV-...)")
    p.add_argument("--name", required=True)
    p.add_argument("--config", type=Path, default=ROOT / "configs" / "system.json")
    p.add_argument("--out", type=Path, default=Path("artifacts/evaluation"))
    a = p.parse_args()
    per_run, cases = [], []
    for folder in a.runs:
        trace = json.loads((folder / "trace.json").read_text())
        inv = json.loads((folder / "investigation.json").read_text())
        per_run.append({"investigation_id": inv["investigation_id"], "diagnostic": inv.get("diagnostic"),
                        "f1_drafts": answer_drafts(trace), "f2": reasoning_action(trace)})
        if inv.get("case_id") and not inv.get("diagnostic"):
            cases.append(inv["case_id"])
    cfg = load_config(a.config)
    detector = Detector(cfg.detector_dir)
    flows_tool = FlowQuery(cfg.db_path, cfg.query_seconds)
    marks = ", ".join(repr(c) for c in sorted(set(cases)) if re.fullmatch(r"case-[0-9]{6}", c))
    flows = [dict(r) for r in flows_tool.db.execute(f"SELECT * FROM flows WHERE flow_id IN ({marks})")] if marks else []
    f3 = erasure(detector, TreeShap(detector), flows, json.loads(cfg.benign_reference_path.read_text())) if flows else []
    f2 = {k: sum(r["f2"][k] for r in per_run) for k in ("replies", "plan_checked", "plan_agree", "reasoning_checked",
                                                        "reasoning_agree")}
    drafts = {k: sum(r["f1_drafts"][k] for r in per_run) for k in ("drafts", "accepted", "rejected")}
    summary = {
        "f1_draft_rejection_rate": drafts["rejected"] / drafts["drafts"] if drafts["drafts"] else None,
        "f2_plan_agreement": f2["plan_agree"] / f2["plan_checked"] if f2["plan_checked"] else None,
        "f2_reasoning_agreement": f2["reasoning_agree"] / f2["reasoning_checked"] if f2["reasoning_checked"] else None,
        "f3_flows": len(f3), "f3_max_local_accuracy_error": max((r["local_accuracy_error"] for r in f3), default=None),
        "f3_comprehensiveness": _mean(f3, "comprehensiveness"), "f3_sufficiency": _mean(f3, "sufficiency"),
        "f3_random_comprehensiveness": _mean(f3, "random_comprehensiveness")}
    a.out.mkdir(parents=True, exist_ok=True)
    out = a.out / f"faithfulness-{a.name}.json"
    out.write_text(json.dumps({"name": a.name, "summary": summary, "drafts": drafts, "f2": f2, "runs": per_run,
                               "f3": f3}, indent=1))
    print(json.dumps(summary, indent=1))
    print(f"-> {out}")


if __name__ == "__main__":
    main()
