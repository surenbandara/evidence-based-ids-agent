"""The audit rules (R1-R4) of evaluation.audit_sheet on a small, made-up investigation."""
import json

from evaluation.audit_sheet import check_claim, sheet

DETECTOR = {"flow_id": "case-1", "benign": 0.01, "syn_flood": 0.99, "port_scan": 0.0, "ftp_bruteforce": 0.0}
SHAP = {"flow_id": "case-1", "class": "syn_flood", "score": 0.99,
        "features": [{"feature": "src_ip_bytes_per_pkt", "value": 40.0, "shap": 0.2162},
                     {"feature": "conn_state", "value": "S0", "shap": -0.05}]}
PASSAGES = [{"passage_id": "RFC4987-01", "title": "RFC 4987", "text": "SYN flooding..."},
            {"passage_id": "NMAP-03", "title": "Nmap", "text": "open ports..."}]


def _event(eid, name, result, kind="tool", status="ok"):
    return {"type": "event", "event_id": eid, "kind": kind, "name": name, "status": status, "result": result,
            "arguments": {}}


def _investigation(tmp_path, assessment):
    folder = tmp_path / "INV-1"
    folder.mkdir()
    trace = [_event("EV-0002", "inspect_traffic", [{"flow_id": "case-1", "conn_state": "S0", "history": "S"}]),
             _event("EV-0004", "run_detector", [DETECTOR]), _event("EV-0006", "explain_prediction", [SHAP]),
             _event("EV-0008", "retrieve_knowledge", PASSAGES), _event("EV-0009", "explain_prediction", None,
                                                                       status="error")]
    (folder / "trace.json").write_text(json.dumps(trace))
    (folder / "response.json").write_text(json.dumps({"investigation_id": "INV-1", "case_id": "case-1",
                                                      "status": "incomplete", "assessment": assessment}))
    (folder / "validation.json").write_text(json.dumps({}))
    (folder / "investigation.json").write_text(json.dumps({"resources": {"seconds": 1.0, "model_calls": 1}}))
    return folder


def _assessment(**over):
    a = {"decision": "attack", "suspected_class": "syn_flood", "uncertainty": "low",
         "model_prediction": {"predicted_class": "syn_flood", "score": 0.99, "evidence_ids": ["EV-0004"]},
         "observed_behaviour": [{"claim": "conn_state is S0", "evidence_ids": ["EV-0002"]}],
         "model_explanation": [{"feature": "src_ip_bytes_per_pkt", "value": 40.0, "shap": 0.2162,
                                "direction": "towards", "claim": "bare SYNs", "evidence_ids": ["EV-0006"]}],
         "scientific_justification": [{"claim": "half-open connections", "evidence_ids": ["EV-0002"],
                                       "source_citations": [{"evidence_id": "EV-0008",
                                                             "passage_id": "RFC4987-01"}]}]}
    a.update(over)
    return a


TRUTH = {"case-1": {"case_id": "case-1", "true_class": "syn_flood", "kind": "typical"}}


def test_a_percentage_is_found_as_a_score_and_an_invented_number_is_not():
    found, missing = check_claim("the detector gives 99% and SHAP 0.5265", [_event("EV-4", "run_detector",
                                                                                   [DETECTOR])])
    assert "99%" in found and "0.5265" in missing


def test_a_claim_set_that_matches_its_tools_and_an_on_topic_passage_has_no_unsupported_claim(tmp_path):
    row, _ = sheet(_investigation(tmp_path, _assessment()), TRUTH)
    assert (row["claims"], row["unsupported"], row["correct"]) == (4, 0, True)


def test_a_shap_value_that_differs_from_explain_prediction_breaks_r2(tmp_path):
    a = _assessment(model_explanation=[{"feature": "src_ip_bytes_per_pkt", "value": 40.0, "shap": 0.3,
                                        "direction": "towards", "claim": "x", "evidence_ids": ["EV-0006"]}])
    row, _ = sheet(_investigation(tmp_path, a), TRUTH)
    assert row["unsupported"] == 1 and row["rules"].get("R2") == 1


def test_citing_a_failed_call_breaks_r3(tmp_path):
    a = _assessment(observed_behaviour=[{"claim": "conn_state is S0", "evidence_ids": ["EV-0009"]}])
    row, _ = sheet(_investigation(tmp_path, a), TRUTH)
    assert row["rules"].get("R3") == 1


def test_a_justification_with_no_passage_or_only_an_off_topic_one_breaks_r4(tmp_path):
    off = [{"claim": "open ports", "evidence_ids": [], "source_citations": [{"evidence_id": "EV-0008",
                                                                          "passage_id": "NMAP-03"}]},
           {"claim": "no source", "evidence_ids": [], "source_citations": []}]
    row, text = sheet(_investigation(tmp_path, _assessment(scientific_justification=off)), TRUTH)
    assert row["rules"].get("R4") == 2
    assert "passages not about syn_flood" in text and "no passage" in text


def test_an_unsure_detector_with_low_uncertainty_and_no_alternatives_is_not_handled(tmp_path):
    global DETECTOR
    saved = DETECTOR
    DETECTOR = {**saved, "syn_flood": 0.6, "benign": 0.4}
    try:
        a = _assessment(model_prediction={"predicted_class": "syn_flood", "score": 0.6, "evidence_ids": ["EV-0004"]})
        row, _ = sheet(_investigation(tmp_path, a), TRUTH)
    finally:
        DETECTOR = saved
    assert row["checks"]["alternatives"].startswith("no:")
