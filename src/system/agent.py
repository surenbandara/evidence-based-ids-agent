"""The agent loop for one question: the model calls query_flows or run_detector, then answers in plain text.

Every model call and tool call goes through the tracer, so each answer comes back with the events that produced it.
Tool results go back to the model labelled with their event ID (e.g. "EV-0002 query_flows result: {...}") and are
kept in the scratchpad under that ID. run_detector takes an event ID, not data: the harness looks up the flows that
query_flows event returned and runs the detector on them. Later questions see earlier questions and answers (not
earlier tool results); the scratchpad lasts until /reset.
"""
import json
from dataclasses import dataclass

from system.detector_tool import TOOL_NAME as DETECTOR
from system.jsonparse import ParseError, parse_json_object
from system.llm import ContextFull
from system.query_tool import TOOL_NAME as QUERY
from system.query_tool import FlowQuery
from system.scratchpad import Scratchpad
from system.trace import TraceEvent, Tracer, now_iso

ACTIONS = (QUERY, DETECTOR, "answer")
ACTION_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "thought": {"type": "string"},
        "action": {"type": "string", "enum": list(ACTIONS)},
        "args": {"type": "object",
                 "properties": {"where": {"type": "string"}, "limit": {"type": "integer"},
                                "event_id": {"type": "string"}, "text": {"type": "string"}},
                 "additionalProperties": False},
    },
    "required": ["thought", "action", "args"],
    "additionalProperties": False,
}


@dataclass
class Turn:
    question: str
    answer: str
    status: str                 # answered or no_answer
    events: list[TraceEvent]


class _Rejected(Exception):
    """The reply is not acted on; the model is told why."""


def _parse(content: str) -> tuple[str, dict]:
    try:
        obj = parse_json_object(content)
    except ParseError as exc:
        raise _Rejected(f"Your reply was not a JSON action ({exc}).") from exc
    action, args = obj.get("action"), obj.get("args", {})
    if action not in ACTIONS:
        raise _Rejected(f"Unknown action {action!r}; use {', '.join(ACTIONS)}.")
    if not isinstance(args, dict):
        raise _Rejected("args must be a JSON object.")
    if action == "answer" and not (isinstance(args.get("text"), str) and args["text"].strip()):
        raise _Rejected("An answer needs a non-empty text.")
    return action, args


def _observation(ev: TraceEvent) -> str:
    """What the model is sent after a tool call: the result as compact JSON, or the error.
    A query result also carries its own event_id, so the model can point run_detector at it."""
    if ev.status != "ok":
        return f"{ev.event_id} {ev.name} error: {ev.error}"
    payload = {"event_id": ev.event_id, **ev.result} if isinstance(ev.result, dict) else ev.result
    return f"{ev.event_id} {ev.name} result:\n{json.dumps(payload, separators=(',', ':'))}"


def _query_summary(result: dict) -> dict:
    return {"matched": result["matched"], "returned": [f["flow_id"] for f in result["flows"]]}


class Agent:
    def __init__(self, model, tracer: Tracer, *, flows: FlowQuery, detector, system_prompt: str,
                 max_model_calls: int, max_tokens: int, default_limit: int) -> None:
        self.model, self.tracer, self.flows, self.detector = model, tracer, flows, detector
        self.system_prompt = system_prompt
        self.max_model_calls, self.max_tokens, self.default_limit = max_model_calls, max_tokens, default_limit
        self.history: list[dict] = []
        self.scratchpad = Scratchpad()

    def reset(self) -> None:
        self.history = []
        self.scratchpad.clear()

    def _run_tool(self, action: str, args: dict) -> TraceEvent:
        if action == QUERY:
            call = {"where": args.get("where"), "limit": args.get("limit", self.default_limit)}
            ev = self.tracer.timed_call("tool", QUERY, call, lambda: self.flows.run(call["where"], call["limit"]),
                                        summarize=_query_summary, to_model=_observation)
            if ev.status == "ok":
                self.scratchpad.put(ev.event_id, QUERY, ev.result["flows"])
            return ev
        source = args.get("event_id")
        ev = self.tracer.timed_call("tool", DETECTOR, {"event_id": source},
                                    lambda: self.detector.predict(self.scratchpad.flows(source)),
                                    summarize=lambda r: {"source": source, "flows": len(r)}, to_model=_observation)
        if ev.status == "ok":
            self.scratchpad.put(ev.event_id, DETECTOR, ev.result)
        return ev

    def ask(self, question: str) -> Turn:
        self.tracer.start_turn(question)
        messages = [{"role": "system", "content": self.system_prompt}, *self.history,
                    {"role": "user", "content": question}]
        answer = None
        stopped = f"No answer: the turn stopped after {self.max_model_calls} model calls."
        for _ in range(self.max_model_calls):
            started = now_iso()
            try:
                c = self.model.complete(messages, max_tokens=self.max_tokens, schema=ACTION_SCHEMA)
            except ContextFull as exc:
                self.tracer.record("model", "action", "error", 0.0, error=f"context window full: {exc}",
                                   started_at=started)
                stopped = "No answer: the conversation no longer fits in the context window. Type /reset."
                break
            messages.append({"role": "assistant", "content": c.content})
            tokens = {"prompt": c.prompt_tokens, "completion": c.completion_tokens}
            try:
                action, args = _parse(c.content)
            except _Rejected as exc:
                retry = f"{exc} Reply with one JSON action: {', '.join(ACTIONS)}."
                ev = self.tracer.record("model", "action", "rejected", c.seconds * 1000, tokens=tokens,
                                        error=str(exc), result=c.content, started_at=started,
                                        to_model=lambda _ev: retry)
                messages.append({"role": "user", "content": ev.sent_to_model})
                continue
            if action == "answer":
                self.tracer.record("model", "answer", "ok", c.seconds * 1000, tokens=tokens, result=c.content,
                                   started_at=started)
                answer = args["text"].strip()
                break
            self.tracer.record("model", "action", "ok", c.seconds * 1000, tokens=tokens,
                               summary={"action": action}, result=c.content, started_at=started)
            ev = self._run_tool(action, args)
            messages.append({"role": "user", "content": ev.sent_to_model})
        if answer is None:
            return Turn(question, stopped, "no_answer", self.tracer.turn_events())
        self.history += [{"role": "user", "content": question}, {"role": "assistant", "content": answer}]
        return Turn(question, answer, "answered", self.tracer.turn_events())
