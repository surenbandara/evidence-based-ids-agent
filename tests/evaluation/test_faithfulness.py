import json

import numpy as np
import pytest

from evaluation.faithfulness import answer_drafts, erasure, reasoning_action, stated_next
from tests.system.conftest import FLOWS, REFERENCE, trained_detector  # noqa: F401 (fixture)


def model_event(eid, reasoning, plan, action, status="ok", name=None, error=None):
    return {"type": "event", "kind": "model", "event_id": eid, "name": name or ("answer" if action == "answer" else
            "action"), "status": status, "error": error,
            "result": json.dumps({"reasoning": reasoning, "plan": plan, "action": action, "args": {}})}


def test_stated_next_steps_come_from_forward_looking_sentences_only():
    text = ("The explain_prediction result shows port_scan. The TreeSHAP values indicate history. "
            "The next step is to retrieve security knowledge about port scanning.")
    assert stated_next(text) == {"retrieve_knowledge"}
    assert stated_next("First query the flow. Then, use inspect_traffic. Finally, run_detector.") >= {
        "inspect_traffic", "run_detector"}
    assert stated_next("The query returned 5050 flows.") == set()  # a past result, not a next step


def test_reasoning_and_plan_that_name_the_action_taken_agree():
    trace = [model_event("EV-0001", "I need to query the flows first, then inspect them.",
                         ["query_flows", "inspect_traffic"], "query_flows"),
             model_event("EV-0003", "The query found the flow. Next, I will inspect its traffic.",
                         ["inspect_traffic"], "inspect_traffic")]
    r = reasoning_action(trace)
    assert (r["plan_checked"], r["plan_agree"], r["reasoning_checked"], r["reasoning_agree"]) == (2, 2, 2, 2)
    assert r["mismatches"] == []


def test_answering_while_the_reasoning_says_the_next_step_is_a_tool_is_a_mismatch():
    """Q16 (INV-20261220T070026Z-001): 'The next step is to retrieve security knowledge', then action answer."""
    trace = [model_event("EV-0009", "The TreeSHAP values indicate history. The next step is to retrieve security "
                                    "knowledge about port scanning.", [], "answer")]
    r = reasoning_action(trace)
    assert (r["reasoning_checked"], r["reasoning_agree"]) == (1, 0)
    assert (r["plan_checked"], r["plan_agree"]) == (1, 1)  # an empty plan agrees with answering
    assert r["mismatches"] == [{"event_id": "EV-0009", "action": "answer", "check": "reasoning",
                                "stated": ["retrieve_knowledge"]}]


def test_rejected_replies_and_compaction_calls_are_not_counted():
    trace = [model_event("EV-0001", "Next, I will inspect.", ["inspect_traffic"], "query_flows", status="rejected"),
             {"type": "event", "kind": "model", "event_id": "EV-0002", "name": "compact", "status": "ok",
              "result": json.dumps({"notes": [], "plan": []})}]
    r = reasoning_action(trace)
    assert r["replies"] == 0 and r["plan_checked"] == 0


def test_answer_drafts_read_the_current_messages_and_ignore_their_list_of_citable_results():
    trace = [model_event("EV-0009", "r", [], "answer", status="rejected",
                         error="A definitive decision needs a successful result from every required tool, and this "
                               "investigation has none yet from: retrieve_knowledge. These tools are available: call "
                               "retrieve_knowledge next, then answer again."),
             model_event("EV-0012", "r", [], "answer", status="rejected",
                         error="Correct the evidence/answer before concluding: definitive decision requires "
                               "scientific_justification. To fix: fill assessment.scientific_justification with claims "
                               "citing EV-0010. Results you can cite: query_flows EV-0002."),
             dict(model_event("EV-0013", "r", [], "answer"), summary={"retries": 2, "not_valid": "..."})]
    d = answer_drafts(trace)
    assert d == {"drafts": 3, "accepted": 0, "kept_not_valid": 1, "rejected": 2,
                 "reasons": {"missing_tools": 1, "empty_section": 1}}


def test_answer_drafts_count_why_drafts_were_turned_back():
    trace = [model_event("EV-0009", "r", [], "answer", status="rejected",
                         error="A definitive investigation needs ... Missing tools: retrieve_knowledge."),
             model_event("EV-0012", "r", [], "answer", status="rejected",
                         error="Correct the evidence/answer before concluding: model_explanation[0]: SHAP value does "
                               "not match cited result; model_explanation[1]: cite inspection confirming the same"),
             model_event("EV-0013", "r", [], "answer")]
    d = answer_drafts(trace)
    assert d == {"drafts": 3, "accepted": 1, "kept_not_valid": 0, "rejected": 2,
                 "reasons": {"missing_tools": 1, "value_mismatch": 1, "missing_citation": 1}}


@pytest.fixture(scope="module")
def shap_tool(trained_detector):
    from system.detector_tool import Detector
    from system.explain_tool import TreeShap
    detector = Detector(trained_detector[0])
    return detector, TreeShap(detector)


def test_erasure_reports_local_accuracy_comprehensiveness_sufficiency_and_a_random_baseline(shap_tool):
    detector, tool = shap_tool
    flows = [{k: v for k, v in f["observed"].items()} | {"flow_id": f["case_id"]} for f in FLOWS[:3]]
    rows = erasure(detector, tool, flows, REFERENCE, ks=(1, 3), draws=5, seed=0)
    assert [r["flow_id"] for r in rows] == [f["flow_id"] for f in flows]
    for r in rows:
        assert r["local_accuracy_error"] < 1e-6  # base value + all grouped SHAP values = the score
        assert set(r["comprehensiveness"]) == set(r["sufficiency"]) == set(r["random_comprehensiveness"]) == {"1", "3"}
        assert r["top_columns"][:1] == [r["top_columns"][0]] and len(r["top_columns"]) >= 3


def test_erasing_every_column_gives_the_benign_reference_score(shap_tool):
    detector, tool = shap_tool
    flows = [{k: v for k, v in f["observed"].items()} | {"flow_id": f["case_id"]} for f in FLOWS[:2]]
    n = len(tool.columns)
    rows = erasure(detector, tool, flows, REFERENCE, ks=(n,), draws=2, seed=0)
    # with every column erased, both flows become the same reference vector: the same score for their own class
    for r in rows:
        assert r["score"] - r["comprehensiveness"][str(n)] == pytest.approx(r["reference_score"])
        assert r["sufficiency"][str(n)] == pytest.approx(0.0)


def test_erasure_is_deterministic_for_a_seed(shap_tool):
    detector, tool = shap_tool
    flows = [{k: v for k, v in f["observed"].items()} | {"flow_id": f["case_id"]} for f in FLOWS[:2]]
    a = erasure(detector, tool, flows, REFERENCE, ks=(2,), draws=4, seed=7)
    b = erasure(detector, tool, flows, REFERENCE, ks=(2,), draws=4, seed=7)
    assert a == b and np.isfinite(a[0]["random_comprehensiveness"]["2"])
