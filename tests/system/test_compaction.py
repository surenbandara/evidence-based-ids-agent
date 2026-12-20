"""Context compaction: when the context is fuller than compact_at, one model call writes notes, and the conversation
is replaced by the question and a checkpoint (an event index written by Python, plus the model's notes)."""
import json

import pytest

from system.agent import Agent
from system.trace import Tracer
from tests.system.test_agent import FakeModel, answer, fake_tools, make_limits, query


def notes(*items, plan=("answer",)):
    return json.dumps({"notes": [{"finding": f, "evidence_ids": ids} for f, ids in items], "plan": list(plan)})


@pytest.fixture
def make(tmp_path, flow_db, knowledge_file):
    def build(replies, compact_at, investigations_dir=None, **limits):
        model = FakeModel(replies)
        tracer = Tracer(tmp_path / "runs", session_id="S1", investigations_dir=investigations_dir)
        agent = Agent(model, tracer, fake_tools(flow_db, knowledge_file), system_prompt="SYS",
                      limits=make_limits(**{"max_model_calls": 6, **limits}), default_limit=5, compact_at=compact_at)
        return agent, model, tracer
    return build


def test_the_conversation_is_replaced_by_the_question_and_a_checkpoint(make):
    agent, model, _ = make([query("conn_state = 'REJ'"), notes(("Two flows are rejected.", ["EV-0002"])),
                            answer("Two (EV-0002).")], compact_at=0.01)
    turn = agent.ask("Find rejected connections.", category="flow_query")
    assert turn.status == "completed" and turn.answer == "Two (EV-0002)."
    notes_call, after = model.calls[1], model.calls[2]
    assert "notes" in notes_call["schema"]["properties"]  # the notes call has its own small grammar
    assert len(after["messages"]) == 2 and after["messages"][0]["content"] == "SYS"
    text = after["messages"][1]["content"]
    assert text.startswith("Find rejected connections.") and "Checkpoint 1:" in text
    checkpoint = json.loads(text.split("Checkpoint 1:", 1)[1].split("\n", 2)[1])
    assert checkpoint["events"] == [{"event_id": "EV-0002", "tool": "query_flows", "status": "ok",
                                     "args": {"where": "conn_state = 'REJ'", "limit": 5, "offset": 0},
                                     "summary": {"total_matching": 2, "saved": 2,
                                                 "flow_ids": ["case-000101", "case-000104"]},
                                     "in_scratchpad": True}]
    assert checkpoint["notes"] == [{"finding": "Two flows are rejected.", "evidence_ids": ["EV-0002"]}]
    assert checkpoint["plan"] == ["answer"]
    assert [f["flow_id"] for f in agent.scratchpad.flows("EV-0002")] == ["case-000101", "case-000104"]


def test_compaction_is_traced_counted_as_a_model_call_and_written_to_a_file(make, tmp_path):
    agent, _, tracer = make([query("conn_state = 'REJ'"), notes(("Two.", ["EV-0002"])), answer("Two.")],
                            compact_at=0.01, investigations_dir=tmp_path / "inv")
    turn = agent.ask("Find rejected connections.", category="flow_query")
    compact = [e for e in turn.events if e.name == "compact"]
    assert len(compact) == 1 and compact[0].kind == "model" and compact[0].status == "ok"
    assert compact[0].summary["file"] == "checkpoint-1.json" and compact[0].summary["dropped_evidence_ids"] == []
    assert all(isinstance(compact[0].summary[k], int) for k in ("context_before", "context_after"))
    saved = json.loads((tracer.investigation_dir / "checkpoint-1.json").read_text())
    assert saved["events"][0]["event_id"] == "EV-0002" and saved["question"] == "Find rejected connections."


def test_notes_keep_only_event_ids_of_successful_tool_results(make):
    agent, model, _ = make([query("conn_state = 'REJ'"),
                            notes(("Two rejected.", ["EV-0002", "EV-0009"]), ("A guess.", ["EV-0001"])),
                            answer("Two.")], compact_at=0.01)
    turn = agent.ask("Find rejected connections.", category="flow_query")
    text = model.calls[2]["messages"][1]["content"]
    checkpoint = json.loads(text.split("Checkpoint 1:", 1)[1].split("\n", 2)[1])
    assert checkpoint["notes"] == [{"finding": "Two rejected.", "evidence_ids": ["EV-0002"]},
                                   {"finding": "A guess.", "evidence_ids": []}]
    assert [e for e in turn.events if e.name == "compact"][0].summary["dropped_evidence_ids"] == ["EV-0009", "EV-0001"]


def test_a_failed_notes_call_still_compacts_with_the_event_index(make):
    agent, model, _ = make([query("conn_state = 'REJ'"), "not json", answer("Two.")], compact_at=0.01)
    turn = agent.ask("Find rejected connections.", category="flow_query")
    assert turn.status == "completed"
    compact = [e for e in turn.events if e.name == "compact"][0]
    assert compact.status == "error" and "notes" in compact.error
    checkpoint = json.loads(model.calls[2]["messages"][1]["content"].split("Checkpoint 1:", 1)[1].split("\n", 2)[1])
    assert checkpoint["notes"] == [] and checkpoint["events"][0]["event_id"] == "EV-0002"


def test_it_compacts_once_until_a_new_tool_result_arrives(make):
    """The checkpoint alone is above a tiny threshold: without this rule every call would compact again."""
    agent, _, _ = make([query("conn_state = 'REJ'"), notes(), query("dst_port = 21"), notes(), answer("Done.")],
                       compact_at=0.01)
    turn = agent.ask("q", category="flow_query")
    assert [e.name for e in turn.events if e.kind == "model"] == ["action", "compact", "action", "compact", "answer"]


def test_no_compaction_when_off_or_when_too_few_calls_are_left(make):
    agent, model, _ = make([query("conn_state = 'REJ'"), answer("Two.")], compact_at=None)
    assert not [e for e in agent.ask("q", category="flow_query").events if e.name == "compact"]
    # 3 calls: the query, then one call left for the notes and none for the answer -> no compaction
    agent, model, _ = make([query("conn_state = 'REJ'"), query("dst_port = 21"), answer("Two.")], compact_at=0.01,
                           max_model_calls=3)
    turn = agent.ask("q", category="flow_query")
    assert not [e for e in turn.events if e.name == "compact"] and turn.answer == "Two."


def test_the_checkpoint_summarises_each_tool_by_its_key_numbers(make):
    from system.agent import _event_summary
    from tests.system.test_agent import detect, explain
    agent, _, _ = make([query("conn_state = 'REJ'"), detect("EV-0002"), explain("EV-0002", "EV-0004"), answer("Scans.")],
                       compact_at=None)
    events = {e.name: _event_summary(e) for e in agent.ask("q", category="flow_query").events if e.kind == "tool"}
    assert events["run_detector"] == [{"flow_id": "case-000101", "predicted": "port_scan", "score": 0.9},
                                      {"flow_id": "case-000104", "predicted": "port_scan", "score": 0.9}]
    assert events["explain_prediction"][0] == {"flow_id": "case-000101", "class": "port_scan", "score": 0.9,
                                               "top_features": [{"feature": "conn_state", "value": "REJ", "shap": 0.4}]}




def test_the_message_the_model_must_still_act_on_survives_compaction(make):
    agent, model, _ = make([query("conn_state = 'REJ'"), notes(), answer("Two.")], compact_at=0.01)
    agent.ask("Find rejected connections.", category="flow_query")
    text = model.calls[2]["messages"][1]["content"]
    kept = text.split("The last message before this checkpoint, still to act on:\n", 1)
    assert len(kept) == 2 and kept[1].startswith("EV-0002 query_flows result: 2 flows")
