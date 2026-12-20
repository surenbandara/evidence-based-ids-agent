from system.report import render
from system.response import build_response
from system.validator import validate
from tests.system.test_validator import CASE, EVENTS, body

RESOURCES = {"seconds": 152.3, "model_calls": 6, "tool_calls": 5, "tokens_in": 17016, "tokens_out": 602,
             "system_prompt": "cached"}


def _report(b=None, category="full_investigation", status="completed"):
    response = build_response("INV-S1-001", CASE, category, status, body() if b is None else b, EVENTS)
    return render("Investigate case-000101.", response, validate(response, EVENTS), RESOURCES)


def test_the_report_heads_with_the_case_the_status_and_the_decision():
    text = _report()
    assert text.startswith("# Investigation INV-S1-001\n")
    assert "**Question:** Investigate case-000101." in text
    assert ("**Case:** case-000101 · **Category:** full_investigation · **Status:** completed · "
            "**Decision:** attack (syn_flood), severity high") in text


def test_every_claim_carries_its_evidence_ids_and_every_source_is_listed():
    text = _report()
    assert "- No handshake completed. [EV-0004]" in text
    assert "- **conn_state** = S0, SHAP +0.4 (towards): conn_state pushed it up. [EV-0008] [EV-0004]" in text
    assert "- SYN cookies help. [EV-0010] [source 1]" in text
    assert "**Detector:** syn_flood, score 0.97 [EV-0006]" in text
    assert ("1. RFC4987-04 (document RFC4987): RFC 4987: TCP SYN Flooding Attacks, IETF. "
            "https://www.rfc-editor.org/rfc/rfc4987.txt (retrieved in EV-0010)") in text


def test_the_validation_and_the_resources_close_the_report():
    text = _report()
    assert "## Validation" in text and "Structurally valid: yes · Complete: yes" in text
    assert "Evidence references resolved: 6/6" in text and "Factual review: not evaluated" in text
    assert "152.3 s, 6 model calls, 5 tool calls, 17016 tokens in / 602 out (system prompt: cached)" in text


def test_a_query_specific_report_lists_findings_and_no_decision():
    b = {"findings": [{"claim": "REJ is rare for benign traffic.", "evidence_ids": ["EV-0004"],
                       "source_citations": []}], "limitations": ["One flow."], "missing_evidence": [],
         "answer": "It was rejected."}
    text = _report(b, category="traffic_comparison")
    assert "**Decision:**" not in text and "## Findings\n- REJ is rare for benign traffic. [EV-0004]" in text
    assert "## Limitations\n- One flow." in text


def test_problems_found_by_the_validator_are_listed():
    b = body()
    b["assessment"]["model_explanation"] = [{"claim": "Unbacked.", "evidence_ids": ["EV-0077"]}]
    text = _report(b)
    assert "Structurally valid: no" in text and "EV-0077 at assessment.model_explanation[0]" in text
