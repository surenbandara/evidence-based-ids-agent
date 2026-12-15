import json

import pytest

from system.agent import ACTION_SCHEMA, Agent
from system.llm import Completion
from system.query_tool import FlowQuery
from system.trace import Tracer
from tests.system.conftest import REFERENCE


class FakeModel:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def complete(self, messages, *, max_tokens, schema=None):
        self.calls.append({"messages": [dict(m) for m in messages], "schema": schema, "max_tokens": max_tokens})
        content = self.replies.pop(0)
        return Completion(content=content, thinking=None, raw=content, prompt_tokens=100, completion_tokens=20,
                          seconds=0.5, finish_reason="stop")


def query(where, limit=None):
    args = {"where": where} if limit is None else {"where": where, "limit": limit}
    return json.dumps({"thought": "look", "action": "query_flows", "args": args})


def answer(text):
    return json.dumps({"thought": "done", "action": "answer", "args": {"text": text}})


def detect(event_id):
    return json.dumps({"thought": "score them", "action": "run_detector", "args": {"event_id": event_id}})


class FakeDetector:
    def __init__(self):
        self.calls = []

    def predict(self, flows):
        self.calls.append([f["flow_id"] for f in flows])
        return [{"flow_id": f["flow_id"], "benign": 0.1, "syn_flood": 0.0, "port_scan": 0.9, "ftp_bruteforce": 0.0}
                for f in flows]


@pytest.fixture
def make_agent(tmp_path, flow_db):
    def make(replies, max_model_calls=4):
        model = FakeModel(replies)
        tracer = Tracer(tmp_path / "runs", session_id="S1")
        agent = Agent(model, tracer, flows=FlowQuery(flow_db, REFERENCE, 2.0), detector=FakeDetector(),
                      system_prompt="SYS", max_model_calls=max_model_calls, max_tokens=400, default_limit=5)
        return agent, model, tracer
    return make


def test_query_then_answer_returns_the_text_and_its_trace(make_agent):
    agent, model, tracer = make_agent([query("conn_state = 'REJ'", 3), answer("Two rejected flows (EV-0002).")])
    turn = agent.ask("Find rejected connections.")
    assert turn.status == "answered" and turn.answer == "Two rejected flows (EV-0002)."
    assert [(e.event_id, e.kind, e.name, e.status) for e in turn.events] == [
        ("EV-0001", "model", "action", "ok"), ("EV-0002", "tool", "query_flows", "ok"),
        ("EV-0003", "model", "answer", "ok")]
    tool_event = turn.events[1]
    assert tool_event.arguments == {"where": "conn_state = 'REJ'", "limit": 3}
    assert tool_event.summary == {"matched": 2, "returned": ["case-000101", "case-000104"]}
    observation = model.calls[1]["messages"][-1]
    assert observation["role"] == "user" and observation["content"].startswith("EV-0002 query_flows result:\n")
    sent = json.loads(observation["content"].split("\n", 1)[1])
    assert list(sent)[0] == "event_id" and sent["event_id"] == "EV-0002"
    assert sent["matched"] == 2 and [f["flow_id"] for f in sent["flows"]] == ["case-000101", "case-000104"]
    assert model.calls[0]["schema"] == ACTION_SCHEMA and model.calls[0]["messages"][0] == {"role": "system",
                                                                                            "content": "SYS"}


def test_missing_limit_uses_the_default(make_agent):
    agent, _, _ = make_agent([query("1 = 1"), answer("ok")])
    turn = agent.ask("All flows?")
    assert turn.events[1].arguments == {"where": "1 = 1", "limit": 5}


def test_tool_error_goes_back_to_the_model_and_into_the_trace(make_agent):
    agent, model, _ = make_agent([query("nope = 1"), query("dst_port = 21"), answer("One FTP flow.")])
    turn = agent.ask("FTP flows?")
    assert [e.status for e in turn.events] == ["ok", "error", "ok", "ok", "ok"]
    assert "no such column" in turn.events[1].error
    assert model.calls[1]["messages"][-1]["content"].startswith("EV-0002 query_flows error: SQL error")
    assert turn.answer == "One FTP flow."


def test_reply_that_is_not_an_action_is_rejected_and_explained(make_agent):
    agent, model, _ = make_agent(["no json here", json.dumps({"action": "drop_table", "args": {}}),
                                  answer("fine")])
    turn = agent.ask("q")
    assert [e.status for e in turn.events] == ["rejected", "rejected", "ok"]
    assert "JSON" in model.calls[1]["messages"][-1]["content"]
    assert "drop_table" in model.calls[2]["messages"][-1]["content"]
    assert turn.answer == "fine"


def test_empty_answer_is_rejected(make_agent):
    agent, _, _ = make_agent([answer("  "), answer("real answer")])
    turn = agent.ask("q")
    assert [e.status for e in turn.events] == ["rejected", "ok"] and turn.answer == "real answer"


def test_turn_stops_at_the_model_call_budget(make_agent):
    agent, model, _ = make_agent([query("1 = 1")] * 3, max_model_calls=3)
    turn = agent.ask("loop forever")
    assert turn.status == "no_answer" and "3 model calls" in turn.answer
    assert len(model.calls) == 3 and [e.kind for e in turn.events] == ["model", "tool"] * 3


def test_next_question_sees_earlier_questions_and_answers_but_not_tool_results(make_agent):
    agent, model, _ = make_agent([query("1 = 1"), answer("Six flows."), answer("Yes.")])
    agent.ask("How many flows?")
    second = agent.ask("Are you sure?")
    messages = model.calls[2]["messages"]
    assert [m["role"] for m in messages] == ["system", "user", "assistant", "user"]
    assert messages[1]["content"] == "How many flows?" and messages[2]["content"] == "Six flows."
    assert not any("query_flows result" in m["content"] for m in messages)
    assert second.events[0].turn == 2


def test_reset_forgets_earlier_turns(make_agent):
    agent, model, _ = make_agent([answer("A."), answer("B.")])
    agent.ask("first")
    agent.reset()
    agent.ask("second")
    assert [m["role"] for m in model.calls[1]["messages"]] == ["system", "user"]


def test_full_context_window_ends_the_turn_with_a_hint(tmp_path, flow_db):
    from system.llm import ContextFull

    class Full(FakeModel):
        def complete(self, messages, **kw):
            raise ContextFull("Requested tokens exceed context window")

    tracer = Tracer(tmp_path / "runs", session_id="S1")
    agent = Agent(Full([]), tracer, flows=FlowQuery(flow_db, REFERENCE, 2.0), detector=FakeDetector(),
                  system_prompt="SYS", max_model_calls=4, max_tokens=400, default_limit=5)
    turn = agent.ask("q")
    assert turn.status == "no_answer" and "/reset" in turn.answer
    assert [(e.kind, e.status) for e in turn.events] == [("model", "error")]


def test_trace_holds_every_model_response_and_exactly_what_the_model_was_sent(make_agent):
    agent, model, _ = make_agent(["no json here", query("conn_state = 'REJ'", 2), answer("Two.")])
    turn = agent.ask("q")
    rejected, action, tool, final = turn.events
    assert rejected.result == "no json here" and action.result == query("conn_state = 'REJ'", 2)
    assert rejected.sent_to_model == model.calls[1]["messages"][-1]["content"]
    assert tool.sent_to_model == model.calls[2]["messages"][-1]["content"]
    assert tool.sent_to_model.startswith("EV-0003 query_flows result:\n")
    assert final.result == answer("Two.")


def test_detector_runs_on_the_flows_a_query_returned(make_agent):
    agent, model, _ = make_agent([query("conn_state = 'REJ'"), detect("EV-0002"), answer("Both look like scans.")])
    turn = agent.ask("Are the rejected flows attacks?")
    assert [(e.kind, e.name, e.status) for e in turn.events] == [
        ("model", "action", "ok"), ("tool", "query_flows", "ok"), ("model", "action", "ok"),
        ("tool", "run_detector", "ok"), ("model", "answer", "ok")]
    run = turn.events[3]
    assert agent.detector.calls == [["case-000101", "case-000104"]]
    assert run.arguments == {"event_id": "EV-0002"}
    assert run.summary == {"source": "EV-0002", "flows": 2}
    assert run.sent_to_model == model.calls[2]["messages"][-1]["content"]
    head, body = run.sent_to_model.split("\n", 1)
    assert head == "EV-0004 run_detector result:"
    assert json.loads(body) == [
        {"flow_id": "case-000101", "benign": 0.1, "syn_flood": 0.0, "port_scan": 0.9, "ftp_bruteforce": 0.0},
        {"flow_id": "case-000104", "benign": 0.1, "syn_flood": 0.0, "port_scan": 0.9, "ftp_bruteforce": 0.0}]


def test_detector_on_a_missing_entry_is_an_error_the_model_sees(make_agent):
    agent, model, _ = make_agent([detect("EV-0009"), answer("Cannot tell.")])
    turn = agent.ask("q")
    run = turn.events[1]
    assert run.status == "error" and "no scratchpad entry EV-0009" in run.error
    assert model.calls[1]["messages"][-1]["content"].startswith("EV-0002 run_detector error: no scratchpad entry")
    assert agent.detector.calls == []


def test_scratchpad_lasts_across_questions_until_reset(make_agent):
    agent, _, _ = make_agent([query("dst_port = 21"), answer("One FTP flow."), detect("EV-0002"), answer("Benign."),
                              detect("EV-0002"), answer("Gone.")])
    agent.ask("FTP flows?")
    assert agent.ask("Run the detector on them.").events[1].status == "ok"
    agent.reset()
    assert agent.ask("Again?").events[1].status == "error"


def test_schema_offers_both_tools_and_the_answer():
    assert ACTION_SCHEMA["properties"]["action"]["enum"] == ["query_flows", "run_detector", "answer"]
    assert "event_id" in ACTION_SCHEMA["properties"]["args"]["properties"]
