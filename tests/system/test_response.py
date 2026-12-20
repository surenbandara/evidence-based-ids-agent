import json

import jsonschema
import pytest

from system.categories import CATEGORY_NAMES
from system.response import ATTACK_CLASSES, answer_schema, build_response, enriched_schema


def _event(event_id, name, result, status="ok", turn=1, session="S1"):
    return {"event_id": event_id, "session_id": session, "turn": turn, "kind": "tool", "name": name,
            "status": status, "arguments": {}, "summary": {}, "result": result, "error": None}


PASSAGE = {"passage_id": "RFC4987-04", "document_id": "RFC4987", "title": "RFC 4987: TCP SYN Flooding Attacks",
           "organisation": "IETF", "url": "https://www.rfc-editor.org/rfc/rfc4987.txt", "text": "...", "score": 3.2}
EVENTS = [_event("EV-0010", "retrieve_knowledge", [PASSAGE])]


# a TreeSHAP claim copied from the explanation EV-0008, its value confirmed by the inspection EV-0004
SHAP_CLAIM = {"feature": "conn_state", "value": "S0", "shap": 0.4, "direction": "towards", "claim": "c",
              "evidence_ids": ["EV-0008", "EV-0004"]}


def full_body(decision="attack", suspected="syn_flood"):
    claim = {"claim": "c", "evidence_ids": ["EV-0004"]}
    return {"assessment": {
        "model_prediction": {"predicted_class": "syn_flood", "score": 0.97, "evidence_ids": ["EV-0006"]},
        "observed_behaviour": [claim], "model_explanation": [dict(SHAP_CLAIM)],
        "scientific_justification": [{"claim": "SYN cookies help.", "evidence_ids": ["EV-0010"],
                                      "source_citations": [{"evidence_id": "EV-0010", "passage_id": "RFC4987-04"}]}],
        "conflicting_evidence": [], "alternative_explanations": ["A busy server."],
        "decision": decision, "suspected_class": suspected, "severity": "high",
        "uncertainty": "Scores are not certainty.", "recommended_response": "Enable SYN cookies."},
        "limitations": ["One flow only."], "missing_evidence": [], "answer": "It is a SYN flood."}


def test_every_categorys_answer_schema_compiles_to_a_llama_cpp_grammar():
    from llama_cpp.llama_grammar import LlamaGrammar
    for category in CATEGORY_NAMES:
        assert LlamaGrammar.from_json_schema(json.dumps(answer_schema(category)), verbose=False)


def test_the_full_answer_is_bounded_and_puts_the_decision_after_the_evidence():
    schema = answer_schema("full_investigation")
    assessment = schema["properties"]["assessment"]["properties"]
    keys = list(assessment)
    assert keys.index("decision") > keys.index("scientific_justification")  # evidence first, then the decision
    claims = assessment["observed_behaviour"]
    assert claims["maxItems"] == 4 and claims["items"]["properties"]["claim"]["maxLength"] == 200
    assert assessment["suspected_class"] == {"enum": [*ATTACK_CLASSES, None]}
    assert list(schema["properties"])[-1] == "answer"
    jsonschema.validate(full_body(), schema)


def test_an_unsupported_query_answers_with_its_limitations_only():
    schema = answer_schema("unsupported_query")
    assert list(schema["properties"]) == ["limitations", "answer"]


def test_the_harness_writes_the_envelope_around_the_models_answer():
    out = build_response("INV-S1-001", "case-000101", "full_investigation", "completed", full_body(), EVENTS)
    assert list(out) == ["investigation_id", "case_id", "query_category", "status", "answer", "assessment",
                         "findings", "limitations", "missing_evidence"]
    assert (out["investigation_id"], out["case_id"], out["status"]) == ("INV-S1-001", "case-000101", "completed")
    assert list(out["assessment"])[:3] == ["decision", "suspected_class", "severity"]  # the report's order


def test_citations_get_their_document_from_the_actual_retrieval_and_nothing_invented():
    out = build_response("INV-S1-001", "case-000101", "full_investigation", "completed", full_body(), EVENTS)
    citation = out["assessment"]["scientific_justification"][0]["source_citations"][0]
    assert citation == {"evidence_id": "EV-0010", "passage_id": "RFC4987-04", "document_id": "RFC4987",
                        "document_title": "RFC 4987: TCP SYN Flooding Attacks", "organisation": "IETF",
                        "source_url": "https://www.rfc-editor.org/rfc/rfc4987.txt", "section": None, "page": None,
                        "paragraph_id": None}
    jsonschema.validate(out, enriched_schema("full_investigation"))


@pytest.mark.parametrize("citation", [{"evidence_id": "EV-0099", "passage_id": "RFC4987-04"},
                                      {"evidence_id": "EV-0010", "passage_id": "RFC9999-01"}])
def test_a_citation_that_does_not_match_a_retrieval_is_left_as_written(citation):
    body = full_body()
    body["assessment"]["scientific_justification"][0]["source_citations"] = [citation]
    out = build_response("INV-S1-001", "case-000101", "full_investigation", "completed", body, EVENTS)
    assert out["assessment"]["scientific_justification"][0]["source_citations"] == [citation]


def test_a_findings_answer_keeps_its_model_prediction_where_the_category_has_one():
    body = {"model_prediction": {"predicted_class": "benign", "score": 0.8, "evidence_ids": ["EV-0004"]},
            "findings": [{"claim": "c", "evidence_ids": ["EV-0004"], "source_citations": []}],
            "limitations": [], "missing_evidence": [], "answer": "Benign."}
    out = build_response("INV-S1-002", "case-000101", "prediction_explanation", "completed", body, [])
    assert out["model_prediction"] == body["model_prediction"] and out["assessment"] is None
    jsonschema.validate(out, enriched_schema("prediction_explanation"))


def test_an_investigation_without_an_answer_says_why():
    out = build_response("INV-S1-003", None, "flow_query", "failed", None, [], reason="the turn stopped after 3 calls")
    assert out["status"] == "failed" and out["answer"] is None and out["findings"] == []
    assert out["limitations"] == ["No answer: the turn stopped after 3 calls"]
