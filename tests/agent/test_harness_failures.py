"""Budgets, tool failures, the closing request and the fallback (spec 6.3, Decisions 5 and 6)."""
import json
import time

import pytest

from agent.harness import investigate
from agent.llm import Completion, ContextFull
from agent.tools import Toolbox, ToolError
from agent.trace import TraceWriter, read_trace
from tests.agent.conftest import ScriptedModel, action, assessment, synthetic_case


@pytest.fixture
def cid(artifacts):
    return synthetic_case(artifacts, "syn_flood")


def two_tool_assessment() -> str:
    """Valid when only E1 run_detector and E2 inspect_traffic exist."""
    return assessment(security_interpretation=[])


def wordy(name: str, words: int = 20, **args) -> str:
    """An action whose whitespace token count is about `words`."""
    return json.dumps({"thought": " ".join(["w"] * words), "action": name, "args": args})


class Clock:
    """A fake clock: returns the listed times in order, then repeats the last one."""

    def __init__(self, times):
        self.times = list(times)

    def __call__(self):
        return self.times.pop(0) if len(self.times) > 1 else self.times[0]


class FailingToolbox(Toolbox):
    def __init__(self, *a, fail=None, sleep=None, **kw):
        super().__init__(*a, **kw)
        self.fail, self.sleep = fail, sleep

    def run(self, name, args):
        if name == self.fail:
            raise ToolError("synthetic failure")
        if name == self.sleep:
            time.sleep(0.5)
        return super().run(name, args)


@pytest.fixture
def run(make_config, tmp_path, cid):
    def _run(outputs, toolbox_cls=Toolbox, toolbox_kw=None, clock=time.monotonic, model=None, **cfg):
        cfg.setdefault("prefetch", ())
        config = make_config(**cfg)
        model = model or ScriptedModel(outputs)
        base = Toolbox.from_config(config)
        toolbox = toolbox_cls(base.store, base.index, config.unavailable_tools, **(toolbox_kw or {}))
        r = investigate(cid, config, model, toolbox, TraceWriter(tmp_path / "t.jsonl", "R"), "R", clock=clock)
        return r, model, read_trace(tmp_path / "t.jsonl")
    return _run


def test_tool_budget_then_closing(run, cid):
    outputs = [action("run_detector", case_id=cid), action("inspect_traffic", case_id=cid),
               action("search_knowledge", query="SYN flood"), two_tool_assessment()]
    r, model, events = run(outputs, budgets={"max_tool_calls": 2})
    a = r.assessment
    assert a["status"] == "budget_exhausted" and a["stop_reason"] == "tool_calls" and a["authored_by"] == "model"
    assert a["validation"]["status"] == "pass" and a["decision"] == "syn_flood"
    assert len([e for e in events if e["type"] == "tool"]) == 2
    assert "budget" in model.calls[-1]["messages"][-1]["content"]
    assert model.calls[-1]["max_tokens"] == 768 and model.calls[-1]["schema"] is not None


def test_closing_fails_gives_fallback(run, cid):
    outputs = [action("run_detector", case_id=cid), action("inspect_traffic", case_id=cid),
               action("search_knowledge", query="SYN flood"), "oops"]
    r, _, _ = run(outputs, budgets={"max_tool_calls": 2})
    a = r.assessment
    assert a["decision"] == "insufficient_evidence" and a["certainty"] == "low" and a["authored_by"] == "harness"
    assert a["status"] == "budget_exhausted" and a["stop_reason"] == "tool_calls"
    assert a["validation"]["status"] == "pass"
    assert a["justification"]["uncertainty"][0]["evidence_ids"] == ["E1", "E2"]


def test_closing_that_fails_validation_gives_fallback(run, cid):
    bad = assessment(security_interpretation=[], uncertainty=[{"claim": "x", "evidence_ids": ["E9"]}])
    outputs = [action("run_detector", case_id=cid), action("inspect_traffic", case_id=cid),
               action("search_knowledge", query="SYN flood"), bad]
    r, model, _ = run(outputs, budgets={"max_tool_calls": 2})
    assert r.assessment["authored_by"] == "harness" and len(model.calls) == 4  # no revision turn after closing


def test_model_call_budget(run, cid):
    outputs = [action("run_detector", case_id=cid), action("inspect_traffic", case_id=cid),
               action("inspect_traffic", case_id=cid), two_tool_assessment()]
    r, model, _ = run(outputs, budgets={"max_model_calls": 3})
    a = r.assessment
    assert a["status"] == "budget_exhausted" and a["stop_reason"] == "model_calls"
    assert len(model.calls) == 4 and "budget" in model.calls[-1]["messages"][-1]["content"]


def test_token_budget(run, cid):
    outputs = [wordy("run_detector", case_id=cid), wordy("inspect_traffic", case_id=cid), "oops"]
    r, model, _ = run(outputs, budgets={"max_completion_tokens": 30})
    assert r.assessment["stop_reason"] == "completion_tokens" and r.assessment["status"] == "budget_exhausted"
    used = 0
    for call, out in zip(model.calls[:-1], outputs):
        assert call["max_tokens"] <= 30 - used
        used += len(out.split())
    assert len(model.calls) == 3


def test_wall_time(run, cid):
    outputs = [action("run_detector", case_id=cid), action("inspect_traffic", case_id=cid), "oops"]
    r, model, _ = run(outputs, clock=Clock([0, 1, 1000]))
    assert r.assessment["stop_reason"] == "wall_time" and r.assessment["status"] == "budget_exhausted"
    assert model.calls[0]["deadline"] == 240  # start + wall_seconds, on the harness clock
    assert len(model.calls) == 2 and model.calls[-1]["deadline"] is None


class DeadlineModel(ScriptedModel):
    """Like ScriptedModel, but the first completion is cut off by the deadline."""

    def complete(self, messages, **kw):
        c = super().complete(messages, **kw)
        if len(self.calls) == 1:
            return Completion(c.content[:10], None, c.raw[:10], c.prompt_tokens, 3, 1.0, "deadline")
        return c


def test_deadline_finish_reason_is_wall_time(run, cid):
    model = DeadlineModel([action("run_detector", case_id=cid), "oops"])
    r, _, events = run(None, model=model)
    assert r.assessment["stop_reason"] == "wall_time" and len(model.calls) == 2
    first = next(e for e in events if e["type"] == "model")
    assert first["status"] == "timeout"  # a cut-off reply is not counted as the model's error


def test_context_full(run, cid):
    r, model, _ = run([action("run_detector", case_id=cid), ContextFull("too long")])
    a = r.assessment
    assert a["stop_reason"] == "context_window" and a["status"] == "budget_exhausted"
    assert a["authored_by"] == "harness" and len(model.calls) == 2


def test_context_full_in_assessment_turn(run, cid):
    r, model, _ = run([action("run_detector", case_id=cid), action("final"), ContextFull("too long")])
    assert r.assessment["stop_reason"] == "context_window" and r.assessment["authored_by"] == "harness"
    assert len(model.calls) == 3


def test_tool_error_retry_once(run, cid):
    ok = assessment(observed_behaviour=[], security_interpretation=[], certainty="low",
                    uncertainty=[{"claim": "Traffic inspection failed twice.", "evidence_ids": ["E2", "E3"]}])
    outputs = [action("run_detector", case_id=cid)] + [action("inspect_traffic", case_id=cid)] * 3 + \
              [action("final"), ok]
    r, model, events = run(outputs, toolbox_cls=FailingToolbox, toolbox_kw={"fail": "inspect_traffic"})
    tools = [e for e in events if e["type"] == "tool"]
    assert [(e["evidence_id"], e["status"]) for e in tools] == [("E1", "ok"), ("E2", "error"), ("E3", "error")]
    assert all(e["injected"] is False for e in tools)
    assert "tool failed: synthetic failure" in model.calls[2]["messages"][-1]["content"]
    assert "Rejected" in model.calls[4]["messages"][-1]["content"]
    assert r.assessment["status"] == "completed" and r.assessment["validation"]["status"] == "pass"
    assert r.evidence["E2"].status == "error"


def test_tool_timeout(run, cid):
    outputs = [action("run_detector", case_id=cid), action("inspect_traffic", case_id=cid), "oops", "oops"]
    r, model, events = run(outputs, toolbox_cls=FailingToolbox, toolbox_kw={"sleep": "inspect_traffic"},
                           budgets={"tool_timeout_seconds": 0.1, "max_tool_calls": 2})
    e2 = next(e for e in events if e.get("evidence_id") == "E2")
    assert e2["duration_ms"] < 450  # the harness did not wait for the stuck tool
    assert e2["status"] == "timeout" and r.evidence["E2"].status == "timeout"
    assert "Observation E2 (inspect_traffic, timeout)" in model.calls[2]["messages"][-1]["content"]


def test_unavailable_detector(run, cid):
    a = assessment(model_evidence={"explained_class": None, "output_scale": "probability", "claims": []},
                   security_interpretation=[], certainty="low",
                   uncertainty=[{"claim": "The detector was unavailable.", "evidence_ids": ["E1"]}])
    r, model, events = run([action("final"), a], prefetch=("run_detector", "inspect_traffic"),
                           unavailable_tools=("run_detector", "explain_prediction"))
    e1 = events[0]
    assert e1["evidence_id"] == "E1" and e1["status"] == "error" and e1["injected"] is True
    assert r.assessment["status"] == "completed" and r.assessment["validation"]["status"] == "pass"
    assert r.assessment["detector"] is None and len(model.calls) == 2  # final was not rejected


def test_two_invalid_actions(run):
    r, _, _ = run(["nonsense", "more nonsense"])
    assert r.assessment["stop_reason"] == "invalid_actions" and r.assessment["status"] == "agent_error"
    assert r.assessment["authored_by"] == "harness"
