import pytest

from agent.harness import investigate
from agent.tools import Toolbox
from agent.trace import TraceWriter, read_trace
from tests.agent.conftest import ScriptedModel, action, assessment, synthetic_case


@pytest.fixture
def cid(artifacts):
    return synthetic_case(artifacts, "syn_flood")


def happy(cid):
    return [action("run_detector", case_id=cid), action("inspect_traffic", case_id=cid),
            action("search_knowledge", query="SYN flood half-open"), action("final"), assessment()]


@pytest.fixture
def run(make_config, tmp_path, cid):
    def _run(outputs, **cfg):
        cfg.setdefault("prefetch", ())
        config = make_config(**cfg)
        model = ScriptedModel(outputs)
        r = investigate(cid, config, model, Toolbox.from_config(config), TraceWriter(tmp_path / "t.jsonl", "R"), "R")
        return r, model, read_trace(tmp_path / "t.jsonl")
    return _run


def test_happy_path(run, cid):
    r, model, events = run(happy(cid))
    a = r.assessment
    assert a["status"] == "completed" and a["authored_by"] == "model" and a["stop_reason"] is None
    assert a["validation"]["status"] == "pass" and list(r.evidence) == ["E1", "E2", "E3"]
    assert a["investigation_id"] == f"R-{cid}" and a["case_id"] == cid and a["config"] == "efficient"
    assert a["detector"]["evidence_id"] == "E1" and a["detector"]["predicted_class"] == "syn_flood"
    assert a["budgets_used"]["tool_calls"] == 3 and a["budgets_used"]["model_calls"] == 5
    assert a["rerun"].startswith("python -m agent.investigate --case " + cid + " --config ")
    assert [e["type"] for e in events][-2:] == ["validation", "final"]
    assert [e["call_id"] for e in events] == [f"C{i}" for i in range(1, len(events) + 1)]
    tool_events = [e for e in events if e["type"] == "tool"]
    assert [e["evidence_id"] for e in tool_events] == ["E1", "E2", "E3"] and all(e["status"] == "ok" for e in tool_events)
    assert events[-1]["result"] == a and events[-1]["messages"] == r.messages
    assert model.resets == 1


def test_wrong_shape_json_is_rejected_not_crashing(run):
    r, _, events = run(["[1,2]", '{"thought": "x", "action": "run_detector", "args": "case"}'])
    a = r.assessment
    assert a["status"] == "agent_error" and a["stop_reason"] == "invalid_actions"
    assert a["decision"] == "insufficient_evidence" and a["authored_by"] == "harness"
    assert [e["status"] for e in events if e["type"] == "model"] == ["rejected", "rejected"]


@pytest.mark.parametrize("bad", ["nonsense", '{"thought": "x"}', '{"thought": "x", "action": "dance", "args": {}}',
                                 '{"thought": "x", "action": "final", "assessment": {"decision": "benign"}, "args": 3}'])
def test_one_rejection_then_recovery(run, cid, bad):
    r, _, events = run([bad] + happy(cid))
    assert r.assessment["status"] == "completed"
    assert [e["status"] for e in events if e["type"] == "model"].count("rejected") == 1


def test_other_case_rejected(run, cid, store):
    other = next(c for c in store.case_ids if c != cid)
    r, model, _ = run([action("run_detector", case_id=other)] + happy(cid))
    assert r.assessment["status"] == "completed"
    assert any("only case" in m["content"] for m in model.calls[1]["messages"] if m["role"] == "user")


def test_final_before_detector(run, cid):
    r, _, _ = run([action("final"), action("final")])
    assert r.assessment["status"] == "agent_error" and r.assessment["stop_reason"] == "final_before_detector"
    only_detector = assessment(observed_behaviour=[], security_interpretation=[],
                               uncertainty=[{"claim": "Only the detector was consulted.", "evidence_ids": ["E1"]}])
    r, model, _ = run([action("final"), action("run_detector", case_id=cid), action("final"), only_detector])
    assert r.assessment["status"] == "completed" and r.assessment["validation"]["status"] == "pass"
    assert any("run the detector first" in m["content"] for m in model.calls[1]["messages"])


def test_revision_turn(run, cid):
    bad = assessment(uncertainty=[{"claim": "x", "evidence_ids": ["E9"]}])
    r, model, events = run(happy(cid)[:-1] + [bad, assessment()])
    assert r.assessment["validation"]["status"] == "pass" and r.assessment["authored_by"] == "model"
    assert any("failed validation" in m["content"] for m in model.calls[-1]["messages"])
    assert [e["type"] for e in events].count("validation") == 2
    r, _, _ = run(happy(cid)[:-1] + [bad, bad])
    assert r.assessment["validation"]["status"] == "fail" and r.assessment["authored_by"] == "model"
    assert r.assessment["status"] == "completed" and r.assessment["validation"]["unsupported"] == [["uncertainty", 0]]


def test_unparseable_assessment_gets_one_retry(run, cid):
    r, _, _ = run(happy(cid)[:-1] + ["not json", assessment()])
    assert r.assessment["validation"]["status"] == "pass"
    r, _, _ = run(happy(cid)[:-1] + ["not json", "still not json"])
    assert r.assessment["status"] == "agent_error" and r.assessment["stop_reason"] == "unparseable_assessment"
    assert r.assessment["authored_by"] == "harness"


def test_thinking_kept_out_of_messages(run, cid):
    outputs = happy(cid)
    outputs[0] = "<think>secret plan</think>\n" + outputs[0]
    r, model, events = run(outputs)
    assert events_with_thinking(events) == ["secret plan"]
    assert all("secret" not in m["content"] for call in model.calls[1:] for m in call["messages"])


def events_with_thinking(events):
    return [e["result"]["thinking"] for e in events if e["type"] == "model" and e["result"]["thinking"]]


def test_prefetch(make_config, tmp_path, cid):
    config = make_config()  # efficient: prefetch run_detector and inspect_traffic
    model = ScriptedModel([action("search_knowledge", query="SYN flood half-open"), action("final"), assessment()])
    r = investigate(cid, config, model, Toolbox.from_config(config), TraceWriter(tmp_path / "t.jsonl", "R"), "R")
    events = read_trace(tmp_path / "t.jsonl")
    assert [(e["evidence_id"], e["caller"]) for e in events[:2]] == [("E1", "harness"), ("E2", "harness")]
    assert events[0]["step"] == 0 and events[0]["tool"] == "run_detector" and events[1]["tool"] == "inspect_traffic"
    first_user = model.calls[0]["messages"][1]["content"]
    assert "Observation E1 (run_detector, ok)" in first_user and "Observation E2 (inspect_traffic, ok)" in first_user
    assert r.assessment["status"] == "completed" and r.assessment["validation"]["status"] == "pass"
    assert model.calls[0]["schema"] is not None
