import functools
import json
import re

import jsonschema
import pytest

from system.agent import Agent, Limits, action_schema, answer_only_schema
from system.categories import CATEGORY_NAMES
from system.response import answer_schema
from system.config import ROOT
from system.guide_tool import ToolGuides
from system.inspect_tool import TrafficInspector
from system.knowledge_tool import KnowledgeBase
from system.llm import Completion
from system.query_tool import FlowQuery
from system.tools import Tools
from system.trace import Tracer
from tests.system.conftest import REFERENCE


class FakeModel:
    def __init__(self, replies):
        self.replies, self.calls, self.begun = list(replies), [], []

    def begin(self, system_prompt):
        self.begun.append(system_prompt)
        return "evaluated" if len(self.begun) == 1 else "cached"

    def count_tokens(self, text):
        return len(text) // 4

    def complete(self, messages, *, max_tokens, schema=None):
        self.calls.append({"messages": [dict(m) for m in messages], "schema": schema, "max_tokens": max_tokens})
        content = self.replies.pop(0)
        return Completion(content=content, thinking=None, raw=content, prompt_tokens=100, completion_tokens=20,
                          seconds=0.5, finish_reason="stop")


def query(where, limit=None):
    args = {"where": where} if limit is None else {"where": where, "limit": limit}
    return json.dumps({"thought": "look", "action": "query_flows", "args": args})


ACTION_SCHEMA = action_schema("flow_query")       # the tests fix the category to flow_query unless they say
ANSWER_SCHEMA = answer_only_schema("flow_query")


def answer(text, **body):
    """A flow_query answer (or another category's, given its fields)."""
    args = body or {"findings": [], "limitations": [], "missing_evidence": []}
    return json.dumps({"thought": "done", "action": "answer", "args": {**args, "answer": text}})


def first(reply, category):
    """A first reply that names the query category."""
    obj = json.loads(reply)
    return json.dumps({"thought": obj["thought"], "query_category": category, "action": obj["action"],
                       "args": obj["args"]})


def assessment(decision="attack", suspected="port_scan", **evidence):
    """A full_investigation answer citing the given event IDs."""
    claim = lambda ev: [{"claim": "c", "evidence_ids": [ev]}] if ev else []  # noqa: E731
    cite = evidence.get("knowledge")
    return answer("It is a port scan.", assessment={
        "model_prediction": ({"predicted_class": "port_scan", "score": 0.9, "evidence_ids": [evidence["detector"]]}
                             if evidence.get("detector") else None),
        "observed_behaviour": claim(evidence.get("inspect")), "model_explanation": claim(evidence.get("explain")),
        "scientific_justification": ([{"claim": "Scans probe ports.", "evidence_ids": [cite],
                                       "source_citations": [{"evidence_id": cite, "passage_id": "TINY-SYN-01"}]}]
                                     if cite else []),
        "conflicting_evidence": [], "alternative_explanations": [], "decision": decision,
        "suspected_class": suspected, "severity": "medium" if decision == "attack" else "none",
        "uncertainty": "u", "recommended_response": "r"}, limitations=[], missing_evidence=[])


def detect(event_id):
    return json.dumps({"thought": "score them", "action": "run_detector", "args": {"event_id": event_id}})


def inspect(event_id):
    return json.dumps({"thought": "values", "action": "inspect_traffic", "args": {"event_id": event_id}})


def knowledge(keywords):
    return json.dumps({"thought": "read up", "action": "retrieve_knowledge", "args": {"keywords": keywords}})


def guide(tool):
    return json.dumps({"thought": "how", "action": "tool_guide", "args": {"tool": tool}})


def payload(text):
    """The JSON line of an observation ("<header>\n<JSON>\nBudget: ...")."""
    return json.loads(text.split("\n")[1])


def explain(query_id, detector_id):
    return json.dumps({"thought": "why", "action": "explain_prediction",
                       "args": {"query_event_id": query_id, "detector_event_id": detector_id}})


class FakeExplainer:
    def __init__(self):
        self.calls = []

    def explain(self, flows, predictions):
        self.calls.append(([f["flow_id"] for f in flows], [p["flow_id"] for p in predictions]))
        return [{"flow_id": f["flow_id"], "class": "port_scan", "score": 0.9, "base_value": 0.25,
                 "features": [{"feature": "conn_state", "value": f["conn_state"], "shap": 0.4}], "rest": 0.25}
                for f in flows]


class FakeDetector:
    def __init__(self):
        self.calls = []

    def predict(self, flows):
        self.calls.append([f["flow_id"] for f in flows])
        return [{"flow_id": f["flow_id"], "benign": 0.1, "syn_flood": 0.0, "port_scan": 0.9, "ftp_bruteforce": 0.0}
                for f in flows]


def fake_tools(flow_db, knowledge_file) -> Tools:
    """Real query, inspection and knowledge tools on the test data; a fake detector and explainer."""
    return Tools(flows=FlowQuery(flow_db, 2.0), inspector=TrafficInspector(REFERENCE), detector=FakeDetector(),
                 explainer=FakeExplainer(), knowledge=KnowledgeBase(knowledge_file),
                 guides=ToolGuides(ROOT / "src" / "system" / "guides"))


def make_limits(max_model_calls=4, max_tokens=400, max_seconds=600.0, n_ctx=8192):
    return Limits(max_model_calls=max_model_calls, max_tokens=max_tokens, max_seconds=max_seconds, n_ctx=n_ctx)


@pytest.fixture
def make_agent(tmp_path, flow_db, knowledge_file):
    def make(replies, clock=lambda: 0.0, category="flow_query", investigations_dir=None, **limits):
        model = FakeModel(replies)
        tracer = Tracer(tmp_path / "runs", session_id="S1", investigations_dir=investigations_dir)
        agent = Agent(model, tracer, fake_tools(flow_db, knowledge_file), system_prompt="SYS",
                      limits=make_limits(**limits), default_limit=5, clock=clock)
        if category:  # fixed, as with --category; None lets the model name it in its first reply
            agent.ask = functools.partial(agent.ask, category=category)
        return agent, model, tracer
    return make


def test_query_then_answer_returns_the_text_and_its_trace(make_agent):
    agent, model, tracer = make_agent([query("conn_state = 'REJ'", 3), answer("Two rejected flows (EV-0002).")])
    turn = agent.ask("Find rejected connections.")
    assert turn.status == "completed" and turn.answer == "Two rejected flows (EV-0002)."
    assert [(e.event_id, e.kind, e.name, e.status) for e in turn.events] == [
        ("EV-0001", "model", "action", "ok"), ("EV-0002", "tool", "query_flows", "ok"),
        ("EV-0003", "model", "answer", "ok")]
    tool_event = turn.events[1]
    assert tool_event.arguments == {"where": "conn_state = 'REJ'", "limit": 3}
    assert tool_event.summary == {"matched": 2, "returned": ["case-000101", "case-000104"]}
    observation = model.calls[1]["messages"][-1]
    assert observation["role"] == "user" and observation["content"].startswith("EV-0002 query_flows result:\n")
    # the model gets only the event ID and counts; the flows stay in the scratchpad, out of its context
    assert json.loads(observation["content"].split("\n")[:2][1]) == {"event_id": "EV-0002", "total_matching": 2,
                                                                         "saved": 2}
    assert [f["flow_id"] for f in agent.scratchpad.flows("EV-0002")] == ["case-000101", "case-000104"]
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


def test_turn_without_an_answer_at_the_last_call_ends_with_no_answer(make_agent):
    agent, model, _ = make_agent([query("1 = 1"), query("dst_port = 21"), query("proto = 'tcp'")],
                                 max_model_calls=3)
    turn = agent.ask("loop forever")
    assert turn.status == "failed" and "3 model calls" in turn.answer and turn.limit == "calls"
    assert len(model.calls) == 3 and model.calls[2]["schema"] == ANSWER_SCHEMA
    assert [(e.kind, e.status) for e in turn.events] == [("model", "ok"), ("tool", "ok")] * 2 + [("model", "rejected")]


def test_each_question_starts_fresh_from_the_system_prompt(make_agent):
    agent, model, _ = make_agent([query("1 = 1"), answer("Six flows."), answer("Yes.")])
    agent.ask("How many flows?")
    second = agent.ask("Are you sure?")
    messages = model.calls[2]["messages"]
    assert [m["role"] for m in messages] == ["system", "user"]  # no earlier question, answer or tool result
    assert messages[1]["content"].startswith("Are you sure?\n\nCategory: flow_query.")
    assert model.begun == ["SYS", "SYS"]  # the model is put back to its state after the system prompt
    assert second.events[0].turn == 2 and second.events[0].event_id == "EV-0001"


def test_the_question_carries_the_budget(make_agent):
    agent, model, _ = make_agent([answer("Hi.")], max_model_calls=6, n_ctx=4096)
    agent.ask("Hello?")
    content = model.calls[0]["messages"][1]["content"]
    assert content.startswith("Hello?\n\nCategory: flow_query.\n")  # a fixed category's brief comes at once
    assert content.endswith("\n\nBudget: 6 model calls; context 4096 tokens.")


def test_every_observation_ends_with_the_budget_left(make_agent):
    agent, model, _ = make_agent([query("conn_state = 'REJ'"), answer("Two.")])
    turn = agent.ask("Rejected flows?")
    last_line = turn.events[1].sent_to_model.splitlines()[-1]
    assert re.fullmatch(r"Budget: 3 of 4 model calls left; context \d+ of 8192 tokens used\.", last_line)
    assert model.calls[0]["schema"] == ACTION_SCHEMA and model.calls[1]["schema"] == ACTION_SCHEMA
    assert turn.limit is None


def test_the_last_model_call_may_only_answer(make_agent):
    agent, model, _ = make_agent([query("conn_state = 'REJ'"), answer("Two rejected flows (EV-0002).")],
                                 max_model_calls=2)
    turn = agent.ask("Rejected flows?")
    assert "This is your last model call: answer now" in turn.events[1].sent_to_model
    assert model.calls[1]["schema"] == ANSWER_SCHEMA
    assert (turn.status, turn.limit) == ("completed", "calls")


def test_the_time_limit_forces_an_answer(make_agent):
    ticks = iter([0.0, 61.0, 61.0, 61.0])
    agent, model, _ = make_agent([query("conn_state = 'REJ'"), answer("Two.")], clock=lambda: next(ticks),
                                 max_seconds=60.0)
    turn = agent.ask("Rejected flows?")
    assert "The time limit is reached: answer now" in turn.events[1].sent_to_model
    assert model.calls[1]["schema"] == ANSWER_SCHEMA and (turn.status, turn.limit) == ("completed", "time")


def test_a_nearly_full_context_forces_an_answer(make_agent):
    agent, model, _ = make_agent([query("conn_state = 'REJ'"), answer("Two.")], n_ctx=900, max_tokens=400)
    turn = agent.ask("Rejected flows?")
    assert "The context is nearly full: answer now" in turn.events[1].sent_to_model
    assert model.calls[1]["schema"] == ANSWER_SCHEMA and turn.limit == "context"


def test_a_result_too_large_for_the_context_is_withheld(make_agent):
    agent, model, _ = make_agent([query("conn_state = 'REJ'"), inspect("EV-0002"), answer("Too big.")],
                                 n_ctx=600, max_tokens=100)
    turn = agent.ask("Show the rejected flows.")
    ev = turn.events[3]
    assert (ev.name, ev.status) == ("inspect_traffic", "ok") and len(ev.result) == 2  # the trace keeps it all
    assert ev.sent_to_model.startswith("EV-0004 inspect_traffic result is too large to show: about ")
    assert "fewer flows" in ev.sent_to_model and '"flow_id"' not in ev.sent_to_model
    assert ev.sent_to_model == model.calls[2]["messages"][-1]["content"]


def test_a_repeated_call_is_not_run_again(make_agent):
    agent, model, _ = make_agent([query("dst_port = 21"), inspect("EV-0002"), inspect("EV-0002"), answer("FTP.")])
    turn = agent.ask("q")
    assert [(e.name, e.status) for e in turn.events if e.kind == "tool"] == [
        ("query_flows", "ok"), ("inspect_traffic", "ok"), ("inspect_traffic", "error")]
    again = turn.events[5]
    assert again.error == "you already made this call as EV-0004; its result is above, use it"
    assert model.calls[3]["messages"][-1]["content"].startswith("EV-0006 inspect_traffic error: you already made")


def test_a_repeated_failed_call_reminds_the_model_that_it_failed(make_agent):
    agent, _, _ = make_agent([query("class = 'port_scan'"), query("class = 'port_scan'"), answer("?")])
    again = agent.ask("q").events[3]
    assert again.status == "error" and again.error.startswith(
        "you already made this call as EV-0002 and it failed (SQL error: no such column: class)")


def test_a_query_without_a_limit_repeats_the_one_with_the_default_limit(make_agent):
    agent, _, _ = make_agent([query("dst_port = 21"), query("dst_port = 21", 5), answer("FTP.")])
    assert "already made this call as EV-0002" in agent.ask("q").events[3].error


def test_tool_guide_sends_the_guide_of_a_tool(make_agent):
    agent, model, _ = make_agent([guide("explain_prediction"), answer("Read it.")])
    turn = agent.ask("How do I read TreeSHAP?")
    ev = turn.events[1]
    text = (ROOT / "src" / "system" / "guides" / "explain_prediction.txt").read_text().strip()
    assert (ev.name, ev.status, ev.arguments, ev.summary) == ("tool_guide", "ok", {"tool": "explain_prediction"},
                                                              {"tool": "explain_prediction"})
    assert ev.sent_to_model.startswith(f"EV-0002 tool_guide result:\n{text}\nBudget: ")
    assert agent.scratchpad.describe() == []


def test_tool_guide_for_an_unknown_tool_is_an_error(make_agent):
    agent, _, _ = make_agent([guide("drop_table"), answer("?")])
    ev = agent.ask("q").events[1]
    assert ev.status == "error" and ev.error.startswith("no guide for 'drop_table'")


def test_each_answer_is_written_to_the_trace_with_how_the_question_ended(make_agent):
    agent, _, tracer = make_agent([query("conn_state = 'REJ'"), answer("Two."), answer("Same.")], max_model_calls=2)
    agent.ask("Rejected flows?")
    agent.ask("Again?")
    records = [json.loads(line) for line in tracer.path.read_text().splitlines()]
    first, second = [r for r in records if r["type"] == "answer"]
    assert {k: first[k] for k in ("turn", "status", "answer", "limit")} == {"turn": 1, "status": "completed",
                                                                           "answer": "Two.", "limit": "calls"}
    assert first["response"]["investigation_id"] == first["validation"]["investigation_id"] == "INV-S1-001"
    # whether the system prompt was read for this question (the warm-up) or came from the cache, and how long it took
    assert first["prepared"]["system_prompt"] == "evaluated" and second["prepared"]["system_prompt"] == "cached"
    assert first["prepared"]["ms"] >= 0


def test_full_context_window_ends_the_turn_with_a_hint(tmp_path, flow_db, knowledge_file):
    from system.llm import ContextFull

    class Full(FakeModel):
        def complete(self, messages, **kw):
            raise ContextFull("Requested tokens exceed context window")

    tracer = Tracer(tmp_path / "runs", session_id="S1")
    agent = Agent(Full([]), tracer, fake_tools(flow_db, knowledge_file), system_prompt="SYS", limits=make_limits(),
                  default_limit=5)
    turn = agent.ask("q", category="flow_query")
    assert turn.status == "failed" and "context window" in turn.answer and turn.limit == "context"
    assert turn.response["limitations"] == ["No answer: the question no longer fits in the model's context window."]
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
    assert agent.tools.detector.calls == [["case-000101", "case-000104"]]
    assert run.arguments == {"event_id": "EV-0002"}
    assert run.summary == {"source": "EV-0002", "flows": 2}
    assert run.sent_to_model == model.calls[2]["messages"][-1]["content"]
    head, body = run.sent_to_model.split("\n")[:2]
    assert head == "EV-0004 run_detector result:"
    predictions = [
        {"flow_id": "case-000101", "benign": 0.1, "syn_flood": 0.0, "port_scan": 0.9, "ftp_bruteforce": 0.0},
        {"flow_id": "case-000104", "benign": 0.1, "syn_flood": 0.0, "port_scan": 0.9, "ftp_bruteforce": 0.0}]
    assert json.loads(body) == {"event_id": "EV-0004", "query_event_id": "EV-0002", "predictions": predictions}
    # the predictions are kept too, with the query they ran on, for explain_prediction
    assert agent.scratchpad.describe() == ["EV-0002 (query_flows, 2 items)", "EV-0004 (run_detector on EV-0002, 2 items)"]
    assert agent.scratchpad.predictions("EV-0004") == ("EV-0002", predictions)


def test_detector_on_a_missing_entry_is_an_error_the_model_sees(make_agent):
    agent, model, _ = make_agent([detect("EV-0009"), answer("Cannot tell.")])
    turn = agent.ask("q")
    run = turn.events[1]
    assert run.status == "error" and "no scratchpad entry EV-0009" in run.error
    assert model.calls[1]["messages"][-1]["content"].startswith("EV-0002 run_detector error: no scratchpad entry")
    assert agent.tools.detector.calls == []


def test_the_scratchpad_is_emptied_for_each_question(make_agent):
    agent, _, _ = make_agent([query("dst_port = 21"), answer("One FTP flow."), detect("EV-0002"), answer("Gone.")])
    agent.ask("FTP flows?")
    ev = agent.ask("Run the detector on them.").events[1]
    assert ev.status == "error" and "no scratchpad entry EV-0002" in ev.error


def test_explain_prediction_explains_a_detector_result_on_its_query(make_agent):
    agent, model, _ = make_agent([query("conn_state = 'REJ'"), detect("EV-0002"), explain("EV-0002", "EV-0004"),
                                  answer("Scans: REJ pushed them up (EV-0006).")])
    turn = agent.ask("Why are the rejected flows scans?")
    assert [(e.name, e.status) for e in turn.events if e.kind == "tool"] == [
        ("query_flows", "ok"), ("run_detector", "ok"), ("explain_prediction", "ok")]
    ev = turn.events[5]
    assert (ev.event_id, ev.arguments) == ("EV-0006", {"query_event_id": "EV-0002", "detector_event_id": "EV-0004"})
    assert ev.summary == {"query": "EV-0002", "detector": "EV-0004", "flows": 2}
    ids = ["case-000101", "case-000104"]
    assert agent.tools.explainer.calls == [(ids, ids)]
    assert ev.sent_to_model == model.calls[3]["messages"][-1]["content"]
    head, body = ev.sent_to_model.split("\n")[:2]
    assert head == "EV-0006 explain_prediction result:"
    assert json.loads(body) == ev.result and [e["flow_id"] for e in ev.result] == ids  # the explanations as they are
    assert turn.answer == "Scans: REJ pushed them up (EV-0006)."


def test_explain_prediction_needs_the_detector_run_made_on_that_same_query(make_agent):
    agent, model, _ = make_agent([query("conn_state = 'REJ'"), query("dst_port = 21"), detect("EV-0002"),
                                  explain("EV-0004", "EV-0006"), answer("?")], max_model_calls=5)
    ev = agent.ask("q").events[7]
    assert (ev.name, ev.status) == ("explain_prediction", "error")
    assert ev.error == ("EV-0006 is the detector run on EV-0002, not on EV-0004; give the event_id of a query_flows "
                        "result and the event_id of the run_detector result made on it")
    assert model.calls[4]["messages"][-1]["content"].startswith("EV-0008 explain_prediction error: EV-0006 is the")
    assert agent.tools.explainer.calls == []


def test_explain_prediction_with_the_two_ids_swapped_says_which_kind_each_must_be(make_agent):
    agent, _, _ = make_agent([query("conn_state = 'REJ'"), detect("EV-0002"), explain("EV-0004", "EV-0002"),
                              answer("?")])
    ev = agent.ask("q").events[5]
    assert ev.status == "error"
    assert ev.error == "EV-0004 is a run_detector result; give the event ID of a query_flows result"


def test_inspect_traffic_shows_a_querys_flows_and_saves_nothing(make_agent):
    agent, model, _ = make_agent([query("conn_state = 'REJ'"), inspect("EV-0002"), answer("Both rejected.")])
    turn = agent.ask("What do the rejected flows look like?")
    ev = turn.events[3]
    assert (ev.event_id, ev.name, ev.status) == ("EV-0004", "inspect_traffic", "ok")
    assert ev.arguments == {"event_id": "EV-0002"} and ev.summary == {"source": "EV-0002", "flows": 2}
    assert [f["flow_id"] for f in ev.result] == ["case-000101", "case-000104"]
    assert ev.result[0]["conn_state_meaning"] == "Connection attempt rejected."
    assert "conn_state=REJ is seen in 0.03% of benign flows" in ev.result[0]["benign_comparison"]["unusual"]
    head, body = ev.sent_to_model.split("\n")[:2]
    assert head == "EV-0004 inspect_traffic result:" and json.loads(body) == ev.result
    assert ev.sent_to_model == model.calls[2]["messages"][-1]["content"]
    assert agent.scratchpad.describe() == ["EV-0002 (query_flows, 2 items)"]  # inspecting keeps nothing


def test_inspect_traffic_on_a_detector_result_is_an_error(make_agent):
    agent, _, _ = make_agent([query("conn_state = 'REJ'"), detect("EV-0002"), inspect("EV-0004"), answer("?")])
    ev = agent.ask("q").events[5]
    assert ev.status == "error"
    assert ev.error == "EV-0004 is a run_detector result; give the event ID of a query_flows result"


def test_retrieve_knowledge_sends_the_best_passages(make_agent):
    agent, model, _ = make_agent([knowledge(["SYN flood", "prevent"]), answer("Use SYN cookies (TINY-SYN-01).")])
    turn = agent.ask("How do I stop a SYN flood?")
    ev = turn.events[1]
    assert (ev.name, ev.status, ev.arguments) == ("retrieve_knowledge", "ok", {"keywords": ["SYN flood", "prevent"]})
    assert ev.summary["keywords"] == ["SYN flood", "prevent"]
    assert ev.summary["passages"][0] == "TINY-SYN-01" and len(ev.summary["passages"]) <= 3
    head, body = ev.sent_to_model.split("\n")[:2]
    assert head == "EV-0002 retrieve_knowledge result:" and json.loads(body) == ev.result
    assert ev.sent_to_model == model.calls[1]["messages"][-1]["content"]
    assert agent.scratchpad.describe() == []  # passages are not kept


def test_retrieve_knowledge_with_a_plain_string_is_an_error(make_agent):
    agent, _, _ = make_agent([knowledge("SYN flood"), answer("?")])
    ev = agent.ask("q").events[1]
    assert ev.status == "error" and ev.error.startswith("keywords must be a list")


def _alternatives():
    return {alt["properties"]["action"]["const"]: alt for alt in ACTION_SCHEMA["oneOf"]}


def test_schema_offers_the_five_tools_the_guide_and_the_answer_each_with_its_own_required_args():
    alts = _alternatives()
    assert list(alts) == ["query_flows", "inspect_traffic", "run_detector", "explain_prediction",
                          "retrieve_knowledge", "tool_guide", "answer"]
    args = {action: (set(alt["properties"]["args"]["properties"]), alt["properties"]["args"]["required"])
            for action, alt in alts.items()}
    assert args == {"query_flows": ({"where", "limit"}, ["where"]),
                    "inspect_traffic": ({"event_id"}, ["event_id"]),
                    "run_detector": ({"event_id"}, ["event_id"]),
                    "explain_prediction": ({"query_event_id", "detector_event_id"},
                                           ["query_event_id", "detector_event_id"]),
                    "retrieve_knowledge": ({"keywords"}, ["keywords"]),
                    "tool_guide": ({"tool"}, ["tool"]),
                    "answer": (set(answer_schema("flow_query")["properties"]), answer_schema("flow_query")["required"])}
    assert alts["tool_guide"]["properties"]["args"]["properties"]["tool"] == {
        "enum": ["query_flows", "inspect_traffic", "run_detector", "explain_prediction", "retrieve_knowledge"]}
    assert ANSWER_SCHEMA == alts["answer"]  # the last call may only answer
    assert alts["retrieve_knowledge"]["properties"]["args"]["properties"]["keywords"] == {
        "type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 8}
    for alt in alts.values():  # the thought comes first, so the model reasons before it picks the action
        assert alt["required"] == ["thought", "action", "args"] and alt["additionalProperties"] is False
        assert alt["properties"]["args"]["additionalProperties"] is False


def test_every_schema_compiles_to_a_llama_cpp_grammar():
    from llama_cpp.llama_grammar import LlamaGrammar
    for category in (None, *CATEGORY_NAMES):
        assert LlamaGrammar.from_json_schema(json.dumps(action_schema(category)), verbose=False)
        assert LlamaGrammar.from_json_schema(json.dumps(answer_only_schema(category)), verbose=False)


def test_the_first_reply_names_the_category_a_tool_call_for_most_an_answer_only_when_unsupported():
    alts = action_schema(None)["oneOf"]
    tools = [a for a in alts if a["properties"]["action"]["const"] != "answer"]
    assert all(a["required"] == ["thought", "query_category", "action", "args"] for a in alts)
    assert all("unsupported_query" not in a["properties"]["query_category"]["enum"] for a in tools)
    (only_answer,) = [a for a in alts if a["properties"]["action"]["const"] == "answer"]
    assert only_answer["properties"]["query_category"] == {"const": "unsupported_query"}
    assert only_answer["properties"]["args"] == answer_schema("unsupported_query")



class RecordingMonitor:
    def __init__(self):
        self.calls = []

    def start(self, session_id, run, question, run_dir=None):
        self.calls.append(("start", session_id, run, question))

    def stop(self, events):
        self.calls.append(("stop", [(e.kind, e.name) for e in events]))


def _monitored_agent(tmp_path, flow_db, knowledge_file, replies):
    monitor = RecordingMonitor()
    tracer = Tracer(tmp_path / "runs", session_id="S1", monitor=monitor)
    agent = Agent(FakeModel(replies), tracer, fake_tools(flow_db, knowledge_file), system_prompt="SYS",
                  limits=make_limits(), default_limit=5)
    agent.ask = functools.partial(agent.ask, category="flow_query")
    return agent, monitor


def test_each_question_is_one_monitored_run_with_its_events(tmp_path, flow_db, knowledge_file):
    agent, monitor = _monitored_agent(tmp_path, flow_db, knowledge_file, [query("conn_state = 'REJ'"), answer("Two."), answer("B.")])
    agent.ask("Find rejected connections.")
    agent.ask("second")
    assert monitor.calls == [
        ("start", "S1", 1, "Find rejected connections."),
        ("stop", [("model", "action"), ("tool", "query_flows"), ("model", "answer"),
                  ("step", "prepare"), ("step", "validate"), ("step", "report")]),
        ("start", "S1", 2, "second"),
        ("stop", [("model", "answer"), ("step", "prepare"), ("step", "validate"), ("step", "report")])]


def test_a_run_is_stopped_even_when_the_model_crashes(tmp_path, flow_db, knowledge_file):
    agent, monitor = _monitored_agent(tmp_path, flow_db, knowledge_file, [])  # the fake model has nothing to say: it raises
    with pytest.raises(IndexError):
        agent.ask("q")
    assert monitor.calls == [("start", "S1", 1, "q"), ("stop", [("step", "prepare")])]


def test_the_thought_is_capped_by_the_grammar_so_the_model_cannot_ramble():
    for category in (None, *CATEGORY_NAMES):
        assert all(alt["properties"]["thought"] == {"type": "string", "maxLength": 150}
                   for alt in action_schema(category)["oneOf"])


def test_the_prompt_describes_every_action_category_and_citation_rule():
    from system.config import ROOT
    prompt = (ROOT / "src" / "system" / "prompt.txt").read_text()
    assert all(action in prompt for action in _alternatives())
    assert all(f"- {category}:" in prompt for category in CATEGORY_NAMES)
    assert all(word in prompt for word in ('"query_category"', '"evidence_ids"', '"source_citations"',
                                           "insufficient_evidence", "at most 150 characters"))


def test_the_prompt_lists_every_column_and_its_examples_are_valid_replies():
    from system.config import ROOT
    from system.flowdb import COLUMNS
    prompt = (ROOT / "src" / "system" / "prompt.txt").read_text()
    columns = prompt[prompt.index("Columns: "):].split(".")[0]
    assert all(column in columns for column in COLUMNS)
    examples = [line for line in prompt.splitlines() if line.startswith('{"thought"')]
    assert len(examples) >= 10
    any_reply = {"anyOf": [action_schema(c) for c in (None, *CATEGORY_NAMES)]}
    for line in examples:  # each example step is a reply the grammar allows, once its placeholders are filled in
        reply = json.loads(re.sub(r"EV-[A-Z]{4}", "EV-0001", line))
        jsonschema.validate(reply, any_reply)
    first_replies = [json.loads(line) for line in examples if '"query_category"' in line]
    assert len(first_replies) == 5  # one per example


# --- categories, status, the completion guard, and the investigation's outputs ---

def test_the_model_names_the_category_in_its_first_reply_and_gets_its_brief_with_the_first_result(make_agent):
    agent, model, _ = make_agent([first(query("conn_state = 'REJ'"), "flow_query"), answer("Two (EV-0002).")],
                                 category=None)
    turn = agent.ask("How many flows were rejected?")
    assert model.calls[0]["schema"] == action_schema(None)
    assert model.calls[0]["messages"][1]["content"] == ("How many flows were rejected?\n\n"
                                                        "Budget: 4 model calls; context 8192 tokens.")
    observation = turn.events[1].sent_to_model
    assert "\n\nCategory: flow_query.\nRequired tools: query_flows." in observation
    assert observation.splitlines()[-1].startswith("Budget: ")
    assert model.calls[1]["schema"] == action_schema("flow_query")  # from now on, that category's answer
    assert (turn.category, turn.status) == ("flow_query", "completed")


def test_an_unsupported_question_is_answered_in_the_first_reply(make_agent):
    reply = json.dumps({"thought": "no tool for this", "query_category": "unsupported_query", "action": "answer",
                        "args": {"limitations": ["No tool reads passwords."], "answer": "I cannot tell."}})
    agent, _, _ = make_agent([reply], category=None)
    turn = agent.ask("What is the admin password?")
    assert (turn.category, turn.status, turn.answer) == ("unsupported_query", "completed", "I cannot tell.")
    assert turn.response["limitations"] == ["No tool reads passwords."]


def test_a_first_reply_without_a_category_or_answering_a_tool_category_is_rejected(make_agent):
    early = json.dumps({"thought": "t", "query_category": "flow_query", "action": "answer",
                        "args": {"findings": [], "limitations": [], "missing_evidence": [], "answer": "Six."}})
    agent, model, _ = make_agent([query("1 = 1"), early, first(query("1 = 1"), "flow_query"), answer("Six.")],
                                 category=None)
    turn = agent.ask("How many flows?")
    assert [e.status for e in turn.events][:2] == ["rejected", "rejected"]
    assert "must name query_category" in model.calls[1]["messages"][-1]["content"]
    assert "first call the tools that give the evidence" in model.calls[2]["messages"][-1]["content"]
    assert turn.category == "flow_query"


def test_the_case_comes_from_the_question_and_is_looked_up(make_agent):
    agent, model, _ = make_agent([answer("x")], category="traffic_comparison", max_model_calls=1)
    turn = agent.ask("Compare CASE-000101 with benign traffic.")
    assert turn.case_id == "case-000101"
    assert "Case: case-000101 (in the flow table)." in model.calls[0]["messages"][1]["content"]


def test_a_given_case_wins_and_a_missing_case_is_reported(make_agent):
    agent, model, _ = make_agent([answer("x")], category="traffic_comparison", max_model_calls=1)
    turn = agent.ask("Compare case-000101 with benign traffic.", case_id="case-999999")
    assert turn.case_id == "case-999999"
    assert "case-999999 is not in the flow table" in model.calls[0]["messages"][1]["content"]


def test_status_is_incomplete_when_a_required_tool_never_succeeded(make_agent):
    agent, _, _ = make_agent([query("nope = 1"), answer("Unknown.")])
    turn = agent.ask("How many?")
    assert turn.status == "incomplete"
    assert turn.validation["tool_validation"]["missing_tools"] == ["query_flows"]


def test_the_guard_turns_back_an_early_attack_decision_once(make_agent):
    replies = [query("flow_id = 'case-000101'"), detect("EV-0002"),
               assessment("attack", detector="EV-0004"),       # turned back: evidence missing
               assessment("attack", detector="EV-0004")]       # accepted: the guard fires once
    agent, model, _ = make_agent(replies, category="full_investigation", max_model_calls=6)
    turn = agent.ask("Investigate case-000101.")
    rejected = turn.events[4]
    assert rejected.status == "rejected"
    assert rejected.error == ("missing evidence: inspect_traffic, explain_prediction, retrieve_knowledge; call "
                              "them, or answer insufficient_evidence.")
    assert turn.status == "incomplete" and turn.response["assessment"]["decision"] == "attack"


def test_the_guard_lets_insufficient_evidence_through(make_agent):
    agent, _, _ = make_agent([query("flow_id = 'case-000101'"),
                              assessment("insufficient_evidence", suspected=None)],
                             category="full_investigation")
    turn = agent.ask("Investigate case-000101.")
    assert [e.status for e in turn.events] == ["ok", "ok", "ok"] and turn.status == "incomplete"


def test_a_full_investigation_is_completed_validated_and_reported(make_agent):
    replies = [query("flow_id = 'case-000101'"), inspect("EV-0002"), detect("EV-0002"),
               explain("EV-0002", "EV-0006"), knowledge(["SYN flood"]),
               assessment(detector="EV-0006", inspect="EV-0004", explain="EV-0008", knowledge="EV-0010")]
    agent, _, _ = make_agent(replies, category="full_investigation", max_model_calls=6)
    turn = agent.ask("Investigate case-000101.")
    assert turn.status == "completed" and turn.investigation_id == "INV-S1-001"
    assert turn.response["investigation_id"] == turn.validation["investigation_id"] == "INV-S1-001"
    assert turn.validation["evidence_validation"]["unresolved_references"] == []
    assert turn.response["assessment"]["scientific_justification"][0]["source_citations"][0]["document_id"] is None
    assert turn.report.startswith("# Investigation INV-S1-001")
    assert turn.resources["model_calls"] == 6 and turn.resources["tool_calls"] == 5
    assert turn.resources["system_prompt"] == "evaluated"


def test_each_investigation_writes_its_four_parts_under_one_id(make_agent, tmp_path):
    agent, _, tracer = make_agent([query("conn_state = 'REJ'"), answer("Two (EV-0002).")],
                                  investigations_dir=tmp_path / "inv")
    agent.ask("How many rejected?")
    folder = tmp_path / "inv" / "INV-S1-001"
    response = json.loads((folder / "response.json").read_text())
    validation = json.loads((folder / "validation.json").read_text())
    summary = json.loads((folder / "investigation.json").read_text())
    trace = json.loads((folder / "trace.json").read_text())  # one JSON list of the records, indented
    assert response["investigation_id"] == validation["investigation_id"] == summary["investigation_id"]
    assert (folder / "report.md").read_text().startswith("# Investigation INV-S1-001")
    assert {r["turn"] for r in trace} == {1} and trace[0]["type"] == "turn" and trace[-1]["type"] == "answer"
    assert [r["name"] for r in trace if r["type"] == "step"] == ["prepare", "validate", "report"]
    assert summary["files"] == {"response": "response.json", "validation": "validation.json",
                                "report": "report.md", "trace": "trace.json", "hardware": "hardware/"}
    assert summary["question"] == "How many rejected?" and summary["request"] == {"category": "flow_query",
                                                                                   "case_id": None}


def _max_lengths(node):
    if isinstance(node, dict):
        if "maxLength" in node:
            yield node["maxLength"]
        for value in node.values():
            yield from _max_lengths(value)
    elif isinstance(node, list):
        for value in node:
            yield from _max_lengths(value)


def test_no_text_limit_is_long_enough_to_crash_llama_cpp():
    """llama-cpp-python 0.3.38 writes maxLength N as N nested optional groups, and llama.cpp segfaults on them from
    about 300 (200 works): the chat died at its first model call with no message. Longer texts have no limit; the
    reply's max_tokens bounds them."""
    for category in (None, *CATEGORY_NAMES):
        for schema in (action_schema(category), answer_only_schema(category)):
            assert max(_max_lengths(schema)) <= 200


def test_a_query_that_matches_nothing_says_how_to_fix_the_condition(make_agent):
    agent, model, _ = make_agent([query("conn_state = 5"), answer("None.")])
    sent = agent.ask("Find rejected flows.").events[1].sent_to_model
    body = payload(sent)
    assert body["total_matching"] == 0 and body["next_offset"] is None
    assert "quoted text codes" in body["hint"] and "conn_state = 'REJ'" in body["hint"]


def test_the_prompt_gives_the_text_values_of_the_coded_columns():
    """Without them the model wrote proto = 1 AND conn_state = 5 and matched nothing."""
    from system.config import ROOT
    prompt = (ROOT / "src" / "system" / "prompt.txt").read_text()
    for value in ("'tcp'", "'udp'", "'icmp'", "'REJ'", "'S0'", "'SF'", "'RSTO'", "'ftp'", "'dns'", "'ssl'", "'-'",
                  "'well_known'", "'registered'", "'dynamic'"):
        assert value in prompt, value
    assert "conn_state = 'REJ'" in prompt


def test_event_id_arguments_must_look_like_event_ids_in_the_grammar():
    """The model passed flow IDs (case-000002) as event IDs; the grammar now only allows EV-NNNN there."""
    for category in (None, "flow_query", "full_investigation"):
        alts = {a["properties"]["action"]["const"]: a["properties"]["args"]["properties"]
                for a in action_schema(category)["oneOf"]}
        for action, arg in [("inspect_traffic", "event_id"), ("run_detector", "event_id"),
                            ("explain_prediction", "query_event_id"), ("explain_prediction", "detector_event_id"),
                            ("read_scratchpad", "event_id")]:
            assert alts[action][arg] == {"type": "string", "pattern": "^EV-[0-9]{4}$"}, (action, arg)


def test_repeating_a_call_after_being_told_it_was_made_forces_an_answer(make_agent):
    """The model repeated one tool_guide call 10 times despite the duplicate message."""
    agent, model, _ = make_agent([guide("query_flows"), guide("query_flows"), guide("query_flows"),
                                  answer("Stopped.")], max_model_calls=6)
    turn = agent.ask("q")
    assert [(e.name, e.status) for e in turn.events if e.kind == "tool"] == [
        ("tool_guide", "ok"), ("tool_guide", "error"), ("tool_guide", "error")]
    assert "You are repeating a call you already made: answer now" in turn.events[-2].sent_to_model
    # answer only (with no knowledge retrieved, source_citations must stay empty)
    assert model.calls[3]["schema"] == answer_only_schema("flow_query", allow_source_citations=False)
    assert turn.limit == "repeat"


def test_the_prompt_does_not_suggest_a_limit_of_one_for_every_query():
    from system.config import ROOT
    prompt = (ROOT / "src" / "system" / "prompt.txt").read_text()
    assert '"limit":1,' not in prompt and "flow_ids" in prompt
