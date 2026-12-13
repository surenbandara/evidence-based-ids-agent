import csv
import json

import pytest

from evaluation.evaluate import (audit_sheets, detector_reference, main, manual_unsupported_rate, results_markdown,
                                 score_run)
from tests.evaluation.conftest import claim, fake_assessment, labels_and_preds, tool_event, write_run

C = ["case-000001", "case-000002", "case-000003", "case-000004"]
LABELS = {C[0]: "syn_flood", C[1]: "port_scan", C[2]: "benign", C[3]: "ftp_bruteforce"}
CASES = {"seed": 42, "main": [{"case_id": c, "reason": "stratified:x"} for c in C], "hard": []}


def example_run(tmp_path, run_id="R2"):
    decisions = ["syn_flood", "insufficient_evidence", "syn_flood", "ftp_bruteforce"]
    assessments = [fake_assessment(run_id, c, d, observed=[claim("seen", "E1")]) for c, d in zip(C, decisions)]
    events = [tool_event(run_id, c, "E1") for c in C]
    return write_run(tmp_path, run_id, assessments, events)


def test_score_run_example(tmp_path):
    s = score_run(example_run(tmp_path), LABELS, CASES)["main"]
    assert s["n"] == 4 and s["accuracy"] == 0.5 and s["abstention_rate"] == 0.25 and s["false_positive_rate"] == 1.0
    assert s["selective_accuracy"] == pytest.approx(2 / 3) and s["macro_f1"] == pytest.approx(5 / 12)
    assert s["decision_counts"] == {"syn_flood": 2, "insufficient_evidence": 1, "ftp_bruteforce": 1}
    assert s["status_counts"] == {"completed": 4}
    assert s["median_seconds"] == pytest.approx(2.0) and s["mean_seconds"] == pytest.approx(2.0)
    assert s["mean_completion_tokens"] == 50 and s["peak_rss_mb"] == 2048.0 and s["energy_mode"] == "estimate"
    assert s["energy_kwh_per_case"] == pytest.approx(0.001)


def test_score_run_sets(tmp_path):
    scores = score_run(example_run(tmp_path), LABELS, CASES)
    assert set(scores) == {"main", "hard", "all"}
    assert scores["hard"] == {"n": 0} and scores["all"]["n"] == 4


def test_tool_completion_excludes_injected(tmp_path):
    events = [tool_event("R", C[0], "E1"), tool_event("R", C[0], "E2"), tool_event("R", C[1], "E1"),
              tool_event("R", C[1], "E2", "error", injected=True, tool="run_detector"),
              tool_event("R", C[2], "E1", "timeout")]
    assessments = [fake_assessment("R", c, "benign") for c in C]
    s = score_run(write_run(tmp_path, "R", assessments, events), LABELS, CASES)["main"]
    assert s["tool_completion"] == pytest.approx(0.6) and s["tool_completion_excl_injected"] == pytest.approx(0.75)


def test_evidence_resolution(tmp_path):
    a = fake_assessment("R", C[0], "syn_flood", observed=[claim("seen", "E1")], model=[claim("model", "E2")],
                        uncertainty=[claim("missing", "E2")])
    events = [tool_event("R", C[0], "E1"), tool_event("R", C[0], "E2", "error")]
    s = score_run(write_run(tmp_path, "R", [a], events), LABELS, CASES)["main"]
    assert s["evidence_resolution"] == pytest.approx(2 / 3)


def test_unsupported_rate_counts_model_authored_only(tmp_path):
    model = fake_assessment("R", C[0], "syn_flood", observed=[claim("a", "E1"), claim("b", "E9")],
                            unsupported=[("observed_behaviour", 1)])
    harness = fake_assessment("R", C[1], "insufficient_evidence", authored_by="harness", status="agent_error",
                              uncertainty=[claim("fallback", "E9")], unsupported=[("uncertainty", 0)])
    s = score_run(write_run(tmp_path, "R", [model, harness], [tool_event("R", C[0], "E1")]), LABELS, CASES)["main"]
    assert s["unsupported_rate_auto"] == pytest.approx(0.5)
    assert s["status_counts"] == {"completed": 1, "agent_error": 1}


def test_missing_assessment_counts_as_harness_error(tmp_path):
    run = example_run(tmp_path)
    (run / "assessments" / f"R2-{C[3]}.json").unlink()
    summary = json.loads((run / "run_summary.json").read_text())
    summary["investigations"][3].update(status="harness_error", decision=None, error="RuntimeError: boom")
    (run / "run_summary.json").write_text(json.dumps(summary))
    s = score_run(run, LABELS, CASES)["main"]
    assert s["n"] == 4 and s["status_counts"]["harness_error"] == 1 and s["accuracy"] == 0.25


def test_detector_reference():
    labels, preds = labels_and_preds()
    lab = {x["case_id"]: x["true_class"] for x in labels}
    ids = [x["case_id"] for x in labels if x["pool"] == "test"][:20]
    ref = detector_reference(preds, lab, ids)
    assert ref["accuracy"] == 1.0 and ref["false_positive_rate"] == 0.0 and ref["n"] == 20


def audit_run(tmp_path):
    ids = [f"case-{i:06d}" for i in range(1, 7)]
    cases = {"seed": 42, "main": [{"case_id": ids[0], "reason": "low_margin"}, {"case_id": ids[1], "reason": "low_margin"},
                                  {"case_id": ids[2], "reason": "stratified:benign"},
                                  {"case_id": ids[3], "reason": "stratified:syn_flood"}],
             "hard": [{"case_id": ids[4], "reason": "hard"}, {"case_id": ids[5], "reason": "hard"}]}
    assessments = [fake_assessment("R2", c, "benign", observed=[claim("one", "E1")],
                                   uncertainty=[claim("two", "E1", "E2")], unsupported=[("uncertainty", 0)])
                   for c in ids]
    events = [e for c in ids for e in (tool_event("R2", c, "E1"), tool_event("R2", c, "E2", "error"))]
    return write_run(tmp_path, "R2", assessments, events), cases


def test_audit_sheets_pick_and_columns(tmp_path):
    run, cases = audit_run(tmp_path)
    claims, invs = audit_sheets(run, cases, 4, 42, tmp_path / "eval")
    rows = list(csv.DictReader(open(claims)))
    inv_rows = list(csv.DictReader(open(invs)))
    assert claims.name == "audit_claims_R2.csv" and invs.name == "audit_investigations_R2.csv"
    picked = {r["case_id"] for r in inv_rows}
    reasons = {c["case_id"]: c["reason"] for c in cases["main"] + cases["hard"]}
    assert len(picked) == 4 and sum(reasons[c] == "hard" for c in picked) >= 1
    assert sum(reasons[c] == "low_margin" for c in picked) >= 1
    assert len(rows) == 8 and set(rows[0]) == {"investigation_id", "case_id", "section", "index", "claim",
                                               "evidence_ids", "passage_ids", "evidence_excerpt", "validator_flag",
                                               "supported"}
    two = next(r for r in rows if r["claim"] == "two")
    assert two["evidence_ids"] == "E1;E2" and "tool failed: synthetic failure" in two["evidence_excerpt"]
    assert two["validator_flag"] == "unsupported" and two["supported"] == ""
    assert all(r["decision_reasonable"] == "" and r["uncertainty_appropriate"] == "" for r in inv_rows)
    assert audit_sheets(run, cases, 4, 42, tmp_path / "eval2")[0].read_text() == claims.read_text()  # seeded


def test_audit_sheets_never_overwritten(tmp_path):
    run, cases = audit_run(tmp_path)
    claims, invs = audit_sheets(run, cases, 4, 42, tmp_path)
    claims.write_text(claims.read_text() + "edited\n")
    invs.write_text(invs.read_text() + "edited too\n")
    audit_sheets(run, cases, 4, 42, tmp_path)
    assert claims.read_text().endswith("edited\n") and invs.read_text().endswith("edited too\n")


def _claims_csv(path, values):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["investigation_id", "claim", "supported"])
        w.writeheader()
        for i, v in enumerate(values):
            w.writerow({"investigation_id": f"R-{i}", "claim": "c", "supported": v})
    return path


def test_manual_rate(tmp_path):
    m = manual_unsupported_rate(_claims_csv(tmp_path / "a.csv", ["yes", "No", "partly", " yes ", ""]))
    assert m == {"audited": 4, "no": 1, "partly": 1, "rate": 0.25}
    assert manual_unsupported_rate(_claims_csv(tmp_path / "b.csv", ["", ""])) is None


def test_results_markdown_has_tables(tmp_path):
    scores = {"R1": score_run(example_run(tmp_path, "R1"), LABELS, CASES),
              "R2": score_run(example_run(tmp_path, "R2"), LABELS, CASES)}
    labels, preds = labels_and_preds()
    ref = detector_reference(preds, {x["case_id"]: x["true_class"] for x in labels}, C)
    md = results_markdown(scores, ref, {"R1": None, "R2": {"audited": 4, "no": 1, "partly": 1, "rate": 0.25}})
    for text in ("R1", "R2", "Detector alone", "Abstention", "Hard", "Peak memory", "Energy", "Manual audit", "0.25"):
        assert text in md


def test_cli(tmp_path):
    run = example_run(tmp_path)
    labels, preds = labels_and_preds()
    lp, pp, cp = tmp_path / "labels.jsonl", tmp_path / "preds.jsonl", tmp_path / "cases.json"
    lab = [{"case_id": c, "true_class": t, "pool": "test"} for c, t in LABELS.items()]
    lp.write_text("".join(json.dumps(x) + "\n" for x in lab))
    pp.write_text("".join(json.dumps(x) + "\n" for x in preds))
    cp.write_text(json.dumps(CASES))
    out = tmp_path / "eval"
    assert main(["--run", str(run), "--labels", str(lp), "--cases", str(cp), "--predictions", str(pp),
                 "--out", str(out), "--audit", "R2=2"]) == 0
    metrics = json.loads((out / "metrics_R2.json").read_text())
    assert metrics["main"]["accuracy"] == 0.5
    assert (out / "results.md").exists() and (out / "audit_claims_R2.csv").exists()


def test_crashed_case_tool_events_count_with_dashed_run_id(tmp_path):
    run_id = "efficient-20261214T010203Z"
    a = fake_assessment(run_id, C[0], "syn_flood")
    events = [tool_event(run_id, C[0], "E1"), tool_event(run_id, C[1], "E1", "error")]
    run = write_run(tmp_path, run_id, [a], events)
    summary = json.loads((run / "run_summary.json").read_text())
    summary["investigations"].append({**summary["investigations"][0], "investigation_id": f"{run_id}-{C[1]}",
                                      "case_id": C[1], "status": "harness_error", "decision": None})
    (run / "run_summary.json").write_text(json.dumps(summary))
    s = score_run(run, LABELS, CASES)["main"]
    assert s["n"] == 2 and s["tool_completion"] == pytest.approx(0.5)
