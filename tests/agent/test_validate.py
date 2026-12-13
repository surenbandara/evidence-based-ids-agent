import copy

import pytest

from agent.validate import numbers_in, validate_assessment

NOTE = "Class scores are uncalibrated random-forest outputs."


def _ev(tool, status, result):
    return {"tool": tool, "arguments": {}, "status": status, "result": result, "caller": "model"}


@pytest.fixture
def evidence():
    return {
        "E1": _ev("run_detector", "ok", {
            "case_id": "case-000001", "predicted_class": "syn_flood", "runner_up": "port_scan", "margin": 0.986,
            "low_margin": False, "model_id": "m", "note": NOTE,
            "class_scores": {"benign": 0.0, "syn_flood": 0.993, "port_scan": 0.007, "ftp_bruteforce": 0.0}}),
        "E2": _ev("inspect_traffic", "ok", {
            "observed": {"conn_state": "REJ", "src_pkts": 1}, "derived": {"src_ip_bytes_per_pkt": 40.0},
            "benign_comparison": {"categorical": {"conn_state": {"value": "REJ", "benign_share": 0.000299}}}}),
        "E3": _ev("search_knowledge", "ok", {"query": "syn flood", "results": [
            {"passage_id": "RFC4987-02", "source": {"title": "RFC", "organisation": "IETF", "url": "https://x"},
             "text": "The SYN flooding attack exhausts the backlog of half-open connections.", "score": 3.2}]}),
        "E4": _ev("explain_prediction", "ok", {
            "explained_class": "syn_flood", "output_scale": "probability", "base_value": 0.25, "score": 0.993,
            "top_features": [{"feature": "src_bytes_per_pkt", "value": 40.0, "shap": 0.31}], "rest_sum": 0.433}),
        "E5": _ev("explain_prediction", "error", None),
    }


def base_assessment(**sections) -> dict:
    a = {"decision": "syn_flood", "certainty": "medium", "certainty_reason": "One explanation call failed.",
         "justification": {
             "observed_behaviour": [{"claim": "The connection attempt was rejected.", "evidence_ids": ["E2"]}],
             "model_evidence": {"explained_class": "syn_flood", "output_scale": "probability",
                                "claims": [{"claim": "Client bytes per packet push syn_flood up.",
                                            "evidence_ids": ["E4"]}]},
             "security_interpretation": [{"claim": "A SYN flood leaves half-open connections.",
                                          "passage_ids": ["RFC4987-02"], "evidence_ids": ["E3"]}],
             "uncertainty": [{"claim": "One explanation call failed.", "evidence_ids": ["E5"]}]}}
    for key, value in sections.items():
        if key in a["justification"]:
            a["justification"][key] = value
        else:
            a[key] = value
    return a


def _checks(result) -> set[int]:
    return {e["check"] for e in result["errors"]}


def test_numbers_in():
    assert numbers_in("40-byte SYN, score 0.99, E3 and T1046") == [(40.0, 0.5, False), (0.99, 0.005, False)]
    (v, tol, pct), = numbers_in("seen in 99.3% of cases")
    assert v == pytest.approx(0.993) and tol == pytest.approx(0.0005) and pct
    (v, tol, _), = numbers_in("a value of 1e-05")
    assert v == pytest.approx(1e-5) and tol == pytest.approx(5e-6)
    assert numbers_in("the 1st and 99th percentiles") == []
    assert numbers_in("SHAP +0.31 and -0.05")[1][0] == pytest.approx(-0.05)


@pytest.mark.parametrize("text,ok", [
    ("Each client packet carried 40 IP bytes.", True), ("40-byte SYN packets", True),
    ("The syn_flood score was 0.99.", True), ("score 99.3%", True), ("REJ is seen in 0.03% of benign connections", True),
    ("Each packet carried 44 bytes.", False), ("score 0.5", False), ("cited in E2 and T1046 only", True)])
def test_number_check(text, ok, evidence):
    a = base_assessment(observed_behaviour=[{"claim": text, "evidence_ids": ["E1", "E2"]}])
    result = validate_assessment(a, evidence, True)
    assert (4 not in _checks(result)) == ok
    assert (["observed_behaviour", 0] in result["unsupported"]) == (not ok)


def test_number_in_passage_text_counts(evidence):
    evidence["E3"]["result"]["results"][0]["text"] += " A timer of 75 seconds is common."
    a = base_assessment(security_interpretation=[{"claim": "Half-open state lasts about 75 seconds.",
                                                  "passage_ids": ["RFC4987-02"], "evidence_ids": ["E3"]}])
    assert validate_assessment(a, evidence, True)["status"] == "pass"


def test_valid_assessment_passes(evidence):
    r = validate_assessment(base_assessment(), evidence, True)
    assert r == {"status": "pass", "errors": [], "warnings": [], "unsupported": []}


def test_uncited_and_unknown_ids(evidence):
    for ids in ([], ["E9"]):
        r = validate_assessment(base_assessment(observed_behaviour=[{"claim": "x", "evidence_ids": ids}]), evidence, True)
        assert 3 in _checks(r) and ["observed_behaviour", 0] in r["unsupported"] and r["status"] == "fail"


def test_failed_evidence_only_in_uncertainty(evidence):
    me = {"explained_class": None, "output_scale": "probability",
          "claims": [{"claim": "SHAP was attempted.", "evidence_ids": ["E5"]}]}
    r = validate_assessment(base_assessment(model_evidence=me), evidence, True)
    assert 3 in _checks(r)
    assert validate_assessment(base_assessment(), evidence, True)["errors"] == []


def test_missing_evidence_must_be_acknowledged(evidence):
    del evidence["E4"]
    me = {"explained_class": None, "output_scale": "probability",
          "claims": [{"claim": "The detector predicted syn_flood.", "evidence_ids": ["E1"]}]}
    silent = base_assessment(model_evidence=me, uncertainty=[{"claim": "Single flow.", "evidence_ids": ["E2"]}])
    r = validate_assessment(silent, evidence, True)
    assert 2 in _checks(r) and any("explain_prediction" in e["message"] for e in r["errors"])
    told = base_assessment(model_evidence=me)
    assert validate_assessment(told, evidence, True)["status"] == "pass"


def test_passage_must_come_from_cited_search(evidence):
    bad_id = [{"claim": "c", "passage_ids": ["RFC4987-09"], "evidence_ids": ["E3"]}]
    assert 5 in _checks(validate_assessment(base_assessment(security_interpretation=bad_id), evidence, True))
    wrong_cite = [{"claim": "c", "passage_ids": ["RFC4987-02"], "evidence_ids": ["E2"]}]
    assert 5 in _checks(validate_assessment(base_assessment(security_interpretation=wrong_cite), evidence, True))
    no_passage = [{"claim": "c", "passage_ids": [], "evidence_ids": ["E3"]}]
    r = validate_assessment(base_assessment(security_interpretation=no_passage), evidence, True)
    assert 5 in _checks(r) and ["security_interpretation", 0] in r["unsupported"]


def test_explained_class_must_match(evidence):
    me = {"explained_class": "port_scan", "output_scale": "probability",
          "claims": [{"claim": "c", "evidence_ids": ["E4"]}, {"claim": "d", "evidence_ids": ["E1"]}]}
    r = validate_assessment(base_assessment(model_evidence=me), evidence, True)
    assert 6 in _checks(r)
    assert ["model_evidence", 0] in r["unsupported"] and ["model_evidence", 1] in r["unsupported"]
    nothing_cited = dict(me, explained_class="syn_flood", claims=[{"claim": "d", "evidence_ids": ["E1"]}])
    assert 6 in _checks(validate_assessment(base_assessment(model_evidence=nothing_cited), evidence, True))


def test_detector_required(evidence):
    del evidence["E1"]
    assert 2 in _checks(validate_assessment(base_assessment(), evidence, True))
    assert validate_assessment(base_assessment(), evidence, False)["status"] == "pass"


def test_warnings(evidence):
    a = base_assessment(decision="port_scan")
    r = validate_assessment(a, evidence, True)
    assert r["status"] == "pass_with_warnings" and [w["check"] for w in r["warnings"]] == [7]
    a["justification"]["uncertainty"].append({"claim": "The detector disagrees.", "evidence_ids": ["E1"]})
    assert validate_assessment(a, evidence, True)["warnings"] == []

    low = {"E1": copy.deepcopy(evidence["E1"]), "E2": evidence["E2"]}
    low["E1"]["result"].update(margin=0.1, low_margin=True)
    b = base_assessment(certainty="high",
                        model_evidence={"explained_class": None, "output_scale": "probability",
                                        "claims": [{"claim": "Detector says syn_flood.", "evidence_ids": ["E1"]}]},
                        security_interpretation=[], uncertainty=[{"claim": "Margin is low.", "evidence_ids": ["E1"]}])
    r = validate_assessment(b, low, True)
    assert sorted(w["check"] for w in r["warnings"]) == [8, 9] and r["status"] == "pass_with_warnings"


def test_shape_error_stops_other_checks(evidence):
    r = validate_assessment({"decision": "x"}, evidence, True)
    assert r["status"] == "fail" and _checks(r) == {1} and r["unsupported"] == []
