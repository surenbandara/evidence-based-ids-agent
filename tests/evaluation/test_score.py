import json

import pytest

from evaluation.score import compare, load_run, predicted_class, resources, score, wilson


def write_run(root, inv, case_id, *, decision="attack", suspected="syn_flood", status="completed", diagnostic=None,
              tools_passed=True, refs=(4, 4), valid=True, seconds=100.0, tokens=(1000, 200), calls=(6, 5),
              hardware=None, prepare_ms=44000.0, system_prompt="evaluated"):
    d = root / inv
    d.mkdir(parents=True)
    assessment = None if decision is None else {"decision": decision, "suspected_class": suspected}
    (d / "response.json").write_text(json.dumps({"investigation_id": inv, "case_id": case_id, "status": status,
                                                 "assessment": assessment}))
    (d / "validation.json").write_text(json.dumps({
        "tool_validation": {"passed": tools_passed},
        "evidence_validation": {"total_references": refs[0], "resolved_references": refs[1]},
        "structurally_valid": valid}))
    (d / "investigation.json").write_text(json.dumps({
        "investigation_id": inv, "case_id": case_id, "status": status, "diagnostic": diagnostic,
        "resources": {"seconds": seconds, "model_calls": calls[0], "tool_calls": calls[1], "tokens_in": tokens[0],
                      "tokens_out": tokens[1], "system_prompt": system_prompt}}))
    (d / "trace.json").write_text(json.dumps([{"type": "step", "name": "prepare", "duration_ms": prepare_ms}]))
    if hardware is not None:
        (d / "hardware").mkdir()
        (d / "hardware" / "summary.json").write_text(json.dumps(hardware))
    return d


@pytest.mark.parametrize("decision, suspected, status, expected", [
    ("benign", None, "completed", "benign"),
    ("attack", "syn_flood", "completed", "syn_flood"),
    ("attack", None, "completed", "attack_unspecified"),
    ("insufficient_evidence", None, "completed", "insufficient_evidence"),
    ("attack", "port_scan", "incomplete", "insufficient_evidence"),  # an incomplete investigation is undecided
    (None, None, "completed", "insufficient_evidence"),
])
def test_predicted_class_rules(decision, suspected, status, expected):
    response = {"status": status, "assessment": None if decision is None else
                {"decision": decision, "suspected_class": suspected}}
    assert predicted_class(response) == expected


def test_undecided_and_missing_cases_count_as_wrong_in_accuracy_and_macro_f1(tmp_path):
    cases = [{"case_id": "case-000001", "true_class": "benign"}, {"case_id": "case-000002", "true_class": "syn_flood"},
             {"case_id": "case-000003", "true_class": "port_scan"}, {"case_id": "case-000004", "true_class": "port_scan"}]
    runs = [load_run(write_run(tmp_path, "INV-A-001", "case-000001", decision="benign", suspected=None)),
            load_run(write_run(tmp_path, "INV-A-002", "case-000002")),
            load_run(write_run(tmp_path, "INV-A-003", "case-000003", decision="insufficient_evidence", suspected=None))]
    s = score(cases, runs)  # case-000004 has no run
    assert s["n"] == 4 and s["accuracy"] == 0.5 and s["missing_runs"] == ["case-000004"]
    # F1: benign 1, syn_flood 1, port_scan 0 (two missed), ftp_bruteforce absent from both -> 0
    assert s["per_class_f1"] == {"benign": 1.0, "syn_flood": 1.0, "port_scan": 0.0, "ftp_bruteforce": 0.0}
    assert s["macro_f1"] == pytest.approx(0.5)
    assert s["confusion"]["port_scan"] == {"insufficient_evidence": 2}


def test_false_positive_rate_counts_benign_cases_called_an_attack_only(tmp_path):
    cases = [{"case_id": f"case-00000{i}", "true_class": "benign"} for i in (1, 2, 3)]
    runs = [load_run(write_run(tmp_path, "INV-A-001", "case-000001", suspected="syn_flood")),
            load_run(write_run(tmp_path, "INV-A-002", "case-000002", decision="insufficient_evidence", suspected=None)),
            load_run(write_run(tmp_path, "INV-A-003", "case-000003", decision="benign", suspected=None))]
    assert score(cases, runs)["false_positive_rate"] == pytest.approx(1 / 3)


def test_coverage_abstention_and_incomplete_are_reported_apart(tmp_path):
    cases = [{"case_id": f"case-00000{i}", "true_class": "syn_flood"} for i in (1, 2, 3, 4)]
    runs = [load_run(write_run(tmp_path, "INV-A-001", "case-000001")),
            load_run(write_run(tmp_path, "INV-A-002", "case-000002", suspected="port_scan")),
            load_run(write_run(tmp_path, "INV-A-003", "case-000003", decision="insufficient_evidence", suspected=None)),
            load_run(write_run(tmp_path, "INV-A-004", "case-000004", status="incomplete"))]
    s = score(cases, runs)
    assert (s["coverage"], s["abstention_rate"], s["incomplete_rate"]) == (0.5, 0.25, 0.25)
    assert s["decided_accuracy"] == 0.5 and s["accuracy"] == 0.25


def test_tool_completion_validity_and_evidence_resolution(tmp_path):
    cases = [{"case_id": "case-000001", "true_class": "syn_flood"}, {"case_id": "case-000002", "true_class": "syn_flood"}]
    runs = [load_run(write_run(tmp_path, "INV-A-001", "case-000001", refs=(6, 6))),
            load_run(write_run(tmp_path, "INV-A-002", "case-000002", tools_passed=False, refs=(4, 3), valid=False))]
    s = score(cases, runs)
    assert s["tool_completion_rate"] == 0.5 and s["structurally_valid_rate"] == 0.5
    assert s["evidence_resolution"] == pytest.approx(9 / 10)


def test_diagnostic_runs_are_left_out_and_counted_apart(tmp_path):
    cases = [{"case_id": "case-000001", "true_class": "port_scan"}]
    runs = [load_run(write_run(tmp_path, "INV-A-001", "case-000001", suspected="port_scan")),
            load_run(write_run(tmp_path, "INV-A-002", "case-000001", decision="insufficient_evidence", suspected=None,
                               diagnostic="no-knowledge"))]
    s = score(cases, runs)
    assert s["accuracy"] == 1.0 and s["diagnostic_runs"] == ["INV-A-002"]


def test_the_latest_run_of_a_case_is_scored_and_the_repeat_is_named(tmp_path):
    cases = [{"case_id": "case-000001", "true_class": "port_scan"}]
    runs = [load_run(write_run(tmp_path, "INV-A-001", "case-000001", suspected="syn_flood")),
            load_run(write_run(tmp_path, "INV-B-001", "case-000001", suspected="port_scan"))]
    s = score(cases, runs)
    assert s["accuracy"] == 1.0 and s["replaced_runs"] == ["INV-A-001"]


def test_unsupported_claim_rate_comes_from_the_manual_audit(tmp_path):
    cases = [{"case_id": "case-000001", "true_class": "port_scan"}]
    runs = [load_run(write_run(tmp_path, "INV-A-001", "case-000001", suspected="port_scan"))]
    audit = [{"investigation_id": "INV-A-001", "claims_checked": 8, "unsupported": 2}]
    assert score(cases, runs, audit)["unsupported_claim_rate"] == 0.25
    assert score(cases, runs)["unsupported_claim_rate"] is None  # not audited yet


def test_wilson_interval_for_15_of_20():
    low, high = wilson(15, 20)
    assert (round(low, 3), round(high, 3)) == (0.531, 0.888)


def test_resources_summarise_time_tokens_calls_memory_energy_and_prepare(tmp_path):
    hw = {"proc_rss_gib": {"max": 3.1}, "energy": {"cpu": "measured: RAPL", "total_j": 1500.0,
                                                    "by_step": {"prepare": {"j": 500.0}}}}
    runs = [load_run(write_run(tmp_path, "INV-A-001", "case-000001", seconds=100.0, tokens=(1000, 200), hardware=hw)),
            load_run(write_run(tmp_path, "INV-A-002", "case-000002", seconds=60.0, tokens=(800, 100),
                               prepare_ms=10.0, system_prompt="cached",
                               hardware={**hw, "proc_rss_gib": {"max": 3.3}, "energy": {**hw["energy"], "total_j": 900.0}}))]
    r = resources(runs)
    assert r["n"] == 2 and r["seconds"]["mean"] == 80.0 and r["seconds"]["total"] == 160.0
    assert r["tokens_in"]["mean"] == 900.0 and r["tokens_out"]["total"] == 300.0
    assert r["peak_rss_gib"]["max"] == 3.3 and r["energy_j"]["mean"] == 1200.0
    assert r["energy_methods"] == ["measured: RAPL"] and r["system_prompt"] == {"evaluated": 1, "cached": 1}
    assert r["prepare_s"]["total"] == pytest.approx(44.01)


def test_resources_without_hardware_say_energy_was_not_recorded(tmp_path):
    r = resources([load_run(write_run(tmp_path, "INV-A-001", "case-000001"))])
    assert r["energy_j"] is None and r["peak_rss_gib"] is None and r["energy_methods"] == []


def test_compare_gives_one_row_per_measure_with_the_change(tmp_path):
    base = {"seconds": {"mean": 200.0}, "tokens_in": {"mean": 1000.0}}
    better = {"seconds": {"mean": 150.0}, "tokens_in": {"mean": 1000.0}}
    rows = compare(base, better, ("seconds", "tokens_in"))
    assert rows == [("seconds", 200.0, 150.0, -0.25), ("tokens_in", 1000.0, 1000.0, 0.0)]


def test_the_stated_decision_ignores_whether_the_investigation_was_complete():
    """Answers are final from evaluation run 3, and most fail validation; the strict score counts them as undecided.
    The decision accuracy reads the decision the agent stated, whatever its status."""
    incomplete = {"status": "incomplete", "assessment": {"decision": "attack", "suspected_class": "port_scan"}}
    assert predicted_class(incomplete) == "insufficient_evidence"
    assert predicted_class(incomplete, require_complete=False) == "port_scan"
    assert predicted_class({"status": "failed", "assessment": None}, require_complete=False) == "insufficient_evidence"


def test_decision_accuracy_is_reported_beside_the_strict_accuracy(tmp_path):
    cases = [{"case_id": "case-000001", "true_class": "benign"}, {"case_id": "case-000002", "true_class": "syn_flood"},
             {"case_id": "case-000003", "true_class": "port_scan"}]
    runs = [load_run(write_run(tmp_path, "INV-A-001", "case-000001", decision="benign", suspected=None)),
            load_run(write_run(tmp_path, "INV-A-002", "case-000002", status="incomplete", valid=False)),
            load_run(write_run(tmp_path, "INV-A-003", "case-000003", decision="insufficient_evidence", suspected=None,
                               status="incomplete"))]
    s = score(cases, runs)
    assert s["correct"] == 1 and s["accuracy"] == pytest.approx(1 / 3)  # strict: only the completed case
    d = s["decision_only"]
    assert d["correct"] == 2 and d["accuracy"] == pytest.approx(2 / 3) and d["accuracy_ci95"] == wilson(2, 3)
    assert d["coverage"] == pytest.approx(2 / 3)
    assert d["per_class_f1"]["syn_flood"] == 1.0 and d["false_positive_rate"] == 0.0
    assert d["confusion"]["port_scan"] == {"insufficient_evidence": 1}


def test_the_wilson_interval_never_goes_below_zero_or_above_one():
    from evaluation.score import wilson
    low, _ = wilson(0, 20)
    _, high = wilson(20, 20)
    assert low >= 0.0 and high <= 1.0
