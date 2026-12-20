import copy

from system.response import build_response
from system.validator import validate
from tests.system.test_response import PASSAGE, full_body


def ev(event_id, name, result, status="ok", turn=1, session="S1", kind="tool"):
    return {"event_id": event_id, "session_id": session, "turn": turn, "kind": kind, "name": name,
            "status": status, "arguments": {}, "summary": {}, "result": result, "error": None}


CASE = "case-000101"
PREDICTION = {"flow_id": CASE, "benign": 0.02, "syn_flood": 0.97, "port_scan": 0.01, "ftp_bruteforce": 0.0}
EVENTS = [
    ev("EV-0001", "action", "{...}", kind="model"),
    ev("EV-0002", "query_flows", {"matched": 1, "flows": [{"flow_id": CASE}]}),
    ev("EV-0004", "inspect_traffic", [{"flow_id": CASE, "conn_state": "S0"}]),
    ev("EV-0006", "run_detector", [PREDICTION]),
    ev("EV-0008", "explain_prediction", [{"flow_id": CASE, "class": "syn_flood", "score": 0.97, "base_value": 0.25,
                                          "features": [{"feature": "conn_state", "value": "S0", "shap": 0.4}],
                                          "rest": 0.32}]),
    ev("EV-0010", "retrieve_knowledge", [PASSAGE]),
]


def body():
    b = full_body()
    a = b["assessment"]
    a["observed_behaviour"] = [{"claim": "No handshake completed.", "evidence_ids": ["EV-0004"]}]
    a["model_explanation"][0]["claim"] = "conn_state pushed it up."
    return b


def check(b=None, events=EVENTS, category="full_investigation", status="completed", case=CASE):
    response = build_response("INV-S1-001", case, category, status, body() if b is None else b, events)
    return validate(response, events)


def test_a_complete_well_cited_investigation_passes_every_check():
    v = check()
    assert v["investigation_id"] == "INV-S1-001" and v["query_category"] == "full_investigation"
    assert v["schema_validation"] == {"passed": True, "errors": []}
    assert v["tool_validation"]["missing_tools"] == [] and v["tool_validation"]["passed"]
    assert v["tool_validation"]["completed_tools"] == ["query_flows", "inspect_traffic", "run_detector",
                                                       "explain_prediction", "retrieve_knowledge"]
    e = v["evidence_validation"]
    assert (e["total_references"], e["resolved_references"], e["resolution_rate"], e["passed"]) == (6, 6, 1.0, True)
    assert v["source_validation"] == {"total_citations": 1, "resolved_citations": 1, "unresolved_citations": [],
                                      "passed": True}
    assert v["structural_validation"] == {"passed": True, "errors": []}
    assert v["factual_review"]["status"] == "not_evaluated"
    assert (v["structurally_valid"], v["complete"]) == (True, True)


def test_an_id_that_is_not_a_successful_tool_result_of_this_investigation_does_not_resolve():
    events = EVENTS + [ev("EV-0012", "run_detector", None, status="error"),
                       ev("EV-0014", "tool_guide", "guide text"),
                       ev("EV-0016", "inspect_traffic", [{"flow_id": CASE}], turn=2)]  # another investigation
    b = body()
    b["assessment"]["observed_behaviour"] = [{"claim": c, "evidence_ids": [i]} for c, i in
                                             (("a", "EV-0012"), ("b", "EV-0014"), ("c", "EV-0016"), ("d", "EV-0099"))]
    e = check(b, events)["evidence_validation"]
    reasons = {u["evidence_id"]: u["reason"] for u in e["unresolved_references"]}
    assert reasons == {"EV-0012": "a failed call",
                       "EV-0014": "not an original evidence-producing tool; cite its source event",
                       "EV-0016": "not in this investigation", "EV-0099": "not in this investigation"}
    assert e["resolution_rate"] == 5 / 9 and not e["passed"]  # 4 bad of 9: the TreeSHAP claim cites 2


def test_a_claim_without_evidence_is_named():
    b = body()
    b["assessment"]["model_explanation"].append({"claim": "Trust me.", "evidence_ids": []})
    e = check(b)["evidence_validation"]
    assert e["findings_without_evidence"] == ["assessment.model_explanation[1]"] and not e["passed"]


def test_a_passage_that_the_cited_retrieval_did_not_return_is_an_unresolved_citation():
    b = body()
    b["assessment"]["scientific_justification"][0]["source_citations"] = [
        {"evidence_id": "EV-0010", "passage_id": "NMAP-01"}, {"evidence_id": "EV-0006", "passage_id": "RFC4987-04"}]
    s = check(b)["source_validation"]
    assert [u["reason"] for u in s["unresolved_citations"]] == [
        "EV-0010 did not return NMAP-01", "EV-0006 is not a retrieve_knowledge result"]
    assert (s["total_citations"], s["resolved_citations"], s["passed"]) == (2, 0, False)


def test_document_details_that_differ_from_the_retrieval_are_caught():
    response = build_response("INV-S1-001", CASE, "full_investigation", "completed", body(), EVENTS)
    citation = response["assessment"]["scientific_justification"][0]["source_citations"][0]
    citation["document_title"] = "A paper that was never retrieved"
    s = validate(response, EVENTS)["source_validation"]
    assert s["unresolved_citations"][0]["reason"] == "document_title differs from the retrieval"


def test_the_quoted_prediction_must_match_the_detectors_output_for_the_case():
    b = body()
    b["assessment"]["model_prediction"] = {"predicted_class": "port_scan", "score": 0.5, "evidence_ids": ["EV-0006"]}
    errors = check(b)["structural_validation"]["errors"]
    assert ("assessment.model_prediction says port_scan 0.5, but EV-0006 gives case-000101 syn_flood 0.97"
            in errors)


def test_each_section_must_cite_its_kind_of_evidence():
    b = body()
    b["assessment"]["observed_behaviour"] = [{"claim": "x", "evidence_ids": ["EV-0006"]}]
    b["assessment"]["scientific_justification"][0]["source_citations"] = []
    errors = check(b)["structural_validation"]["errors"]
    assert "assessment.observed_behaviour[0] cites no inspect_traffic result" in errors
    assert "assessment.scientific_justification[0] cites no passage" in errors


def test_the_decision_and_the_suspected_class_must_agree():
    b = body()
    b["assessment"]["decision"], b["assessment"]["suspected_class"] = "benign", "syn_flood"
    errors = check(b)["structural_validation"]["errors"]
    assert "a benign decision with suspected_class syn_flood" in errors


def test_evidence_about_another_flow_does_not_support_the_case():
    events = [e if e["name"] != "inspect_traffic" else ev("EV-0004", "inspect_traffic", [{"flow_id": "case-000104"}])
              for e in EVENTS]
    errors = check(events=events)["structural_validation"]["errors"]
    assert "assessment.observed_behaviour[0] cites EV-0004, which does not cover case-000101" in errors


def test_insufficient_evidence_without_the_required_tools_is_valid_but_not_complete():
    events = EVENTS[:4]  # no explanation, no knowledge
    b = body()
    a = b["assessment"]
    a.update(decision="insufficient_evidence", suspected_class=None, model_explanation=[],
             scientific_justification=[])
    b["missing_evidence"] = ["explain_prediction and retrieve_knowledge did not run."]
    v = check(b, events, status="incomplete")
    assert v["structurally_valid"] and not v["complete"]
    assert v["tool_validation"]["missing_tools"] == ["explain_prediction", "retrieve_knowledge"]


def test_an_attack_decision_without_the_required_tools_is_a_structural_error():
    b = body()
    b["assessment"]["scientific_justification"] = []
    errors = check(b, EVENTS[:4], status="incomplete")["structural_validation"]["errors"]
    assert "decision attack without explain_prediction, retrieve_knowledge" in errors


def test_a_query_specific_answer_is_checked_without_forcing_a_classification():
    b = {"findings": [{"claim": "REJ is rare for benign traffic.", "evidence_ids": ["EV-0004"],
                       "source_citations": []}],
         "limitations": ["Deviation alone does not establish an attack."], "missing_evidence": [],
         "answer": "It was rejected, which benign traffic rarely is."}
    v = check(b, EVENTS[:3], category="traffic_comparison")
    assert v["structurally_valid"] and v["complete"]
    assert v["tool_validation"]["required_tools"] == ["query_flows", "inspect_traffic"]


def test_a_failed_investigation_is_reported_as_such_and_its_envelope_is_valid():
    response = build_response("INV-S1-001", CASE, "full_investigation", "failed", None, EVENTS[:1],
                              reason="context full")
    v = validate(response, EVENTS[:1])
    assert v["schema_validation"]["passed"] and v["structural_validation"]["passed"]
    assert not v["complete"] and v["evidence_validation"]["total_references"] == 0


def test_a_response_that_breaks_its_schema_is_reported_with_where():
    b = copy.deepcopy(body())
    b["assessment"]["severity"] = "catastrophic"
    v = check(b)
    assert not v["schema_validation"]["passed"] and not v["structurally_valid"]
    assert any(err.startswith("assessment.severity:") for err in v["schema_validation"]["errors"])
