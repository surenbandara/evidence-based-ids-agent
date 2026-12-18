"""The agent loop for one question, in the ReAct pattern (Yao et al., ICLR 2023): the model writes a thought and an
action, the harness runs the action and sends back what it observed, and this repeats until the model answers.

The model calls tools (query_flows, inspect_traffic, run_detector, explain_prediction, retrieve_knowledge) in the
order it chooses, and can read the full guide to any of them with tool_guide; the system prompt only introduces them.
Every model call and tool call goes through the tracer, so each answer comes back with the events that produced it.
Tool results go back to the model labelled with their event ID (e.g. "EV-0002 query_flows result: {...}").
- query_flows: the matching flows are kept in the scratchpad under the event ID; the model gets only that ID and how
  many flows match in the whole table (total_matching) and were saved, so its context does not grow with flow data.
- inspect_traffic: takes a query's event ID and sends that query's flows to the model with their meanings and benign
  comparison. Nothing is kept.
- run_detector: takes a query's event ID, runs the detector on those flows, sends all predictions to the model and
  keeps them in the scratchpad with the query they ran on.
- explain_prediction: takes a query's event ID and the detector run made on it, and sends TreeSHAP explanations of
  each flow's verdict.
- retrieve_knowledge: takes keywords and sends the best passages of the local security collection.
- tool_guide: takes a tool's name and sends its guide (src/system/guides/<tool>.txt).
The model never copies data into a call: tools that work on earlier results get event IDs and the harness looks the
data up.

Each question is answered on its own: it starts from the system prompt and the question only, with an empty
scratchpad, its events are numbered from EV-0001, and the model is put back to its state after the system prompt
(model.begin). The same question therefore gets exactly the same input every time, and a run can be repeated
(system.replay).

Limits (Limits: configs/system.json, or the chat's flags):
- max_model_calls and max_seconds per question, max_tokens per reply, n_ctx tokens of context.
- The question tells the model its budget, and every observation ends with what is left: model calls and context
  tokens. Never seconds: they differ from run to run, and the model would see different text each time.
- The model's last call may only answer (the grammar allows nothing else), and so may its next call once the time
  limit has passed or the context is nearly full (less room left than two replies).
- A tool result too large for the context left is not sent; the model is told its size and asked for a smaller call.
- A call the model already made in this question is not run again; it is told the earlier event ID (and the error,
  if that call failed).
"""
import json
import time
from dataclasses import asdict, dataclass
from typing import Callable

from system.categories import CATEGORIES, CATEGORY_NAMES, brief, case_in
from system.detector_tool import TOOL_NAME as DETECTOR
from system.explain_tool import TOOL_NAME as EXPLAIN
from system.guide_tool import GUIDED_TOOLS, TOOL_NAME as GUIDE
from system.inspect_tool import TOOL_NAME as INSPECT
from system.jsonparse import ParseError, parse_json_object
from system.knowledge_tool import TOOL_NAME as KNOWLEDGE
from system.llm import ContextFull
from system.query_tool import TOOL_NAME as QUERY
from system.report import render
from system.response import answer_schema, build_response
from system.scratchpad import Scratchpad, ScratchpadError
from system.tools import Tools
from system.trace import TraceEvent, Tracer, now_iso
from system.validator import validate

TOOLS = (QUERY, INSPECT, DETECTOR, EXPLAIN, KNOWLEDGE, GUIDE)
ACTIONS = (*TOOLS, "answer")
THOUGHT_MAX_CHARS = 150  # the grammar ends the thought here: output tokens are the slowest part of a call on a CPU
_STRING = {"type": "string"}
# Each tool's arguments, and which of them the grammar makes the model write.
TOOL_ARGS: dict[str, tuple[dict, list[str]]] = {
    QUERY: ({"where": _STRING, "limit": {"type": "integer"}}, ["where"]),
    INSPECT: ({"event_id": _STRING}, ["event_id"]),
    DETECTOR: ({"event_id": _STRING}, ["event_id"]),
    EXPLAIN: ({"query_event_id": _STRING, "detector_event_id": _STRING}, ["query_event_id", "detector_event_id"]),
    KNOWLEDGE: ({"keywords": {"type": "array", "items": _STRING, "minItems": 1, "maxItems": 8}}, ["keywords"]),
    GUIDE: ({"tool": {"enum": list(GUIDED_TOOLS)}}, ["tool"]),
}
_TOOL_CATEGORIES = [c for c in CATEGORY_NAMES if c != "unsupported_query"]


def _alternative(action: str, args: dict, category: dict | None = None) -> dict:
    props = {"thought": {"type": "string", "maxLength": THOUGHT_MAX_CHARS}}
    if category is not None:
        props["query_category"] = category
    props |= {"action": {"const": action}, "args": args}
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


def _tool_args(action: str) -> dict:
    props, required = TOOL_ARGS[action]
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


def action_schema(category: str | None) -> dict:
    """The grammar of the model's next reply: one alternative per action, each with its own arguments.
    Before the category is known (None), the reply also names it: a tool call for a category that uses tools, or
    an answer for unsupported_query. Once it is known, the answer is that category's structured answer."""
    if category is None:
        return {"oneOf": [*(_alternative(a, _tool_args(a), {"enum": _TOOL_CATEGORIES}) for a in TOOLS),
                          answer_only_schema(None)]}
    return {"oneOf": [*(_alternative(a, _tool_args(a)) for a in TOOLS), answer_only_schema(category)]}


def answer_only_schema(category: str | None) -> dict:
    """When a limit is reached, the model may only answer."""
    if category is None:
        return _alternative("answer", answer_schema("unsupported_query"), {"const": "unsupported_query"})
    return _alternative("answer", answer_schema(category))


FORCED = {  # why the model's next call may only answer, as the model is told
    "calls": "This is your last model call: answer now from the evidence above, and say what is missing.",
    "time": "The time limit is reached: answer now from the evidence above, and say what is missing.",
    "context": "The context is nearly full: answer now from the evidence above, and say what is missing.",
}
_MARGIN = 16  # tokens the chat template adds around each message (an estimate)


@dataclass(frozen=True)
class Limits:
    max_model_calls: int   # per question
    max_tokens: int        # per reply
    max_seconds: float     # per question; checked after each step, so the answer itself may run past it
    n_ctx: int             # the model's context window, in tokens

    @classmethod
    def from_config(cls, cfg) -> "Limits":
        return cls(max_model_calls=cfg.max_model_calls, max_tokens=cfg.max_tokens, max_seconds=cfg.max_seconds,
                   n_ctx=cfg.n_ctx)


@dataclass
class Turn:
    """One investigation: what the model answered, its envelope, its validation and its report."""
    question: str
    answer: str                 # the answer text, or why there is none
    status: str                 # execution: completed, incomplete (a required tool never succeeded) or failed
    events: list[TraceEvent]
    limit: str | None = None    # calls, time or context: the limit that made the model answer, or stopped it
    prepared: dict | None = None  # {"system_prompt": evaluated/cached/reset, "ms": time to prepare the model}
    investigation_id: str | None = None
    category: str | None = None
    case_id: str | None = None
    response: dict | None = None    # the structured response (system.response)
    validation: dict | None = None  # the validator's result (system.validator)
    report: str | None = None       # the readable report (system.report)
    resources: dict | None = None   # time, model and tool calls, tokens


class _Rejected(Exception):
    """The reply is not acted on; the model is told why."""


def _parse(content: str, name_category: bool) -> tuple[str, dict, str | None]:
    """The action, its args and, in a first reply that must name it, the query category."""
    try:
        obj = parse_json_object(content)
    except ParseError as exc:
        raise _Rejected(f"Your reply was not a JSON action ({exc}).") from exc
    action, args = obj.get("action"), obj.get("args", {})
    if action not in ACTIONS:
        raise _Rejected(f"Unknown action {action!r}; use {', '.join(ACTIONS)}.")
    if not isinstance(args, dict):
        raise _Rejected("args must be a JSON object.")
    if action == "answer" and not (isinstance(args.get("answer"), str) and args["answer"].strip()):
        raise _Rejected("An answer needs a non-empty answer text.")
    category = None
    if name_category:
        category = obj.get("query_category")
        if category not in CATEGORIES:
            raise _Rejected(f"Your first reply must name query_category: one of {', '.join(CATEGORY_NAMES)}.")
        if (category == "unsupported_query") != (action == "answer"):
            raise _Rejected("Only unsupported_query is answered at once; for the other categories, first call the "
                            "tools that give the evidence.")
    return action, args, category


def _observation(ev: TraceEvent) -> str:
    """What the model is sent after a tool call, as compact JSON (a guide as its text), or the error.
    A query sends only its event_id and counts: its flows go to the scratchpad, not into the model's context.
    The detector sends all its predictions, with its own event_id and its query's (both needed by
    explain_prediction). The other tools send their whole result."""
    if ev.status != "ok":
        return f"{ev.event_id} {ev.name} error: {ev.error}"
    if ev.name == GUIDE:
        return f"{ev.event_id} {ev.name} result:\n{ev.result}"
    if ev.name == QUERY:
        payload = {"event_id": ev.event_id, "total_matching": ev.result["matched"], "saved": len(ev.result["flows"])}
    elif ev.name == DETECTOR:
        payload = {"event_id": ev.event_id, "query_event_id": ev.arguments["event_id"], "predictions": ev.result}
    else:
        payload = ev.result
    return f"{ev.event_id} {ev.name} result:\n{json.dumps(payload, separators=(',', ':'))}"


def _query_summary(result: dict) -> dict:
    return {"matched": result["matched"], "returned": [f["flow_id"] for f in result["flows"]]}


class Agent:
    def __init__(self, model, tracer: Tracer, tools: Tools, *, system_prompt: str, limits: Limits,
                 default_limit: int, clock: Callable[[], float] = time.monotonic) -> None:
        self.model, self.tracer, self.tools = model, tracer, tools
        self.system_prompt, self.limits, self.default_limit, self.clock = system_prompt, limits, default_limit, clock
        self.scratchpad = Scratchpad()

    def _arguments(self, action: str, args: dict) -> dict:
        """The call as it is run and traced (a query without a limit gets the default one)."""
        if action == QUERY:
            return {"where": args.get("where"), "limit": args.get("limit", self.default_limit)}
        return {name: args.get(name) for name in TOOL_ARGS[action][0]}

    def _run_tool(self, action: str, call: dict) -> TraceEvent:
        send = lambda ev: self._send(_observation(ev), ev)  # noqa: E731
        if action == QUERY:
            ev = self.tracer.timed_call("tool", QUERY, call, lambda: self.tools.flows.run(call["where"], call["limit"]),
                                        summarize=_query_summary, to_model=send)
            if ev.status == "ok":
                self.scratchpad.put(ev.event_id, QUERY, ev.result["flows"])
            return ev
        if action == DETECTOR:
            source = call["event_id"]
            ev = self.tracer.timed_call("tool", DETECTOR, call,
                                        lambda: self.tools.detector.predict(self.scratchpad.flows(source)),
                                        summarize=lambda r: {"source": source, "flows": len(r)}, to_model=send)
            if ev.status == "ok":
                self.scratchpad.put(ev.event_id, DETECTOR, ev.result, source=source)
            return ev
        if action == INSPECT:
            source = call["event_id"]
            return self.tracer.timed_call("tool", INSPECT, call,
                                          lambda: self.tools.inspector.inspect(self.scratchpad.flows(source)),
                                          summarize=lambda r: {"source": source, "flows": len(r)}, to_model=send)
        if action == EXPLAIN:
            return self.tracer.timed_call(
                "tool", EXPLAIN, call, lambda: self._explain(**call),
                summarize=lambda r: {"query": call["query_event_id"], "detector": call["detector_event_id"],
                                     "flows": len(r)},
                to_model=send)
        if action == GUIDE:
            return self.tracer.timed_call("tool", GUIDE, call, lambda: self.tools.guides.read(call["tool"]),
                                          summarize=lambda r: {"tool": call["tool"]}, to_model=send)
        keywords = call["keywords"]
        return self.tracer.timed_call("tool", KNOWLEDGE, call, lambda: self.tools.knowledge.search(keywords),
                                      summarize=lambda r: {"keywords": keywords,
                                                           "passages": [p["passage_id"] for p in r]},
                                      to_model=send)

    def _call_tool(self, action: str, args: dict) -> TraceEvent:
        """Run the call, unless the model already made it in this question."""
        call = self._arguments(action, args)
        key = json.dumps([action, call], sort_keys=True, default=str)
        earlier = self._done.get(key)
        if earlier is None:
            ev = self._run_tool(action, call)
            self._done[key] = ev
            return ev
        if earlier.status != "ok":
            error = (f"you already made this call as {earlier.event_id} and it failed ({earlier.error}); "
                     "change the call or answer")
        elif earlier.event_id in self._withheld:
            error = (f"you already made this call as {earlier.event_id} and its result was too large to show; "
                     "make a smaller call")
        else:
            error = f"you already made this call as {earlier.event_id}; its result is above, use it"
        return self.tracer.record("tool", action, "error", 0.0, arguments=call, error=error,
                                  to_model=lambda ev: self._send(_observation(ev)))

    def _explain(self, query_event_id, detector_event_id) -> list[dict]:
        """TreeSHAP on a query's flows and the detector run made on them, both looked up in the scratchpad."""
        flows = self.scratchpad.flows(query_event_id, arg="query_event_id")
        source, predictions = self.scratchpad.predictions(detector_event_id)
        if source != query_event_id:
            raise ScratchpadError(f"{detector_event_id} is the detector run on {source}, not on {query_event_id}; "
                                  "give the event_id of a query_flows result and the event_id of the run_detector "
                                  "result made on it")
        return self.tools.explainer.explain(flows, predictions)

    def _send(self, text: str, ev: TraceEvent | None = None) -> str:
        """The text for the model after a step, with the budget left; a tool result that would not leave room for a
        reply is replaced by its size. Decides whether the next call may only answer."""
        lim = self.limits
        size = self.model.count_tokens(text)
        room = lim.n_ctx - self._used - _MARGIN
        if ev is not None and ev.status == "ok" and size + lim.max_tokens > room:
            self._withheld.add(ev.event_id)
            text = (f"{ev.event_id} {ev.name} result is too large to show: about {size} tokens, and {room} tokens of "
                    "context are left. Make a smaller call: fewer flows (a lower limit or a narrower condition).")
        if self._brief_due:  # the category was named in the reply before: its brief comes with this result
            text = f"{text}\n\n{brief(self._category, self._case, self.tools.flows)}"
            self._brief_due = False
        size = self.model.count_tokens(text)
        self._used += size + _MARGIN
        left = lim.max_model_calls - self._calls
        budget = f"Budget: {left} of {lim.max_model_calls} model calls left; context {self._used} of {lim.n_ctx} tokens used."
        self._used += self.model.count_tokens(budget)
        self._force = self._limit_reached(left)
        return f"{text}\n{budget}" + (f"\n{FORCED[self._force]}" if self._force else "")

    def _limit_reached(self, calls_left: int) -> str | None:
        lim = self.limits
        if calls_left <= 0:
            return None
        if calls_left == 1:
            return "calls"
        if self.clock() - self._start >= lim.max_seconds:
            return "time"
        if lim.n_ctx - self._used < 2 * lim.max_tokens:
            return "context"
        return None

    def _missing_tools(self) -> list[str]:
        """The category's required tools that have not succeeded yet in this investigation."""
        done = {e.name for e in self.tracer.turn_events() if e.kind == "tool" and e.status == "ok"}
        return [t for t in CATEGORIES[self._category].required_tools if t not in done] if self._category else []

    def _guard(self, args: dict, forced: str | None) -> None:
        """A full investigation may not decide benign or attack while a required tool has not succeeded: the answer
        is turned back once, while the model can still call tools."""
        if self._category != "full_investigation" or forced or self._guarded:
            return
        if (args.get("assessment") or {}).get("decision") not in ("benign", "attack"):
            return
        missing = self._missing_tools()
        if missing:
            self._guarded = True
            them = "it" if len(missing) == 1 else "them"
            raise _Rejected(f"missing evidence: {', '.join(missing)}; call {them}, or answer insufficient_evidence.")

    def ask(self, question: str, category: str | None = None, case_id: str | None = None) -> Turn:
        """One investigation. category and case_id are what the caller fixes (--category, --case); otherwise the model
        names the category in its first reply and the case is read from the question."""
        if category is not None and category not in CATEGORIES:
            raise ValueError(f"unknown category {category!r}; use one of {', '.join(CATEGORY_NAMES)}")
        self.tracer.start_turn(question, request={"category": category, "case_id": case_id})
        try:
            turn, body, reason = self._ask(question, category, case_id or case_in(question))
            self._finish(turn, body, reason)
            self.tracer.record_answer(turn.status, turn.answer, turn.limit, turn.prepared,
                                      investigation_id=turn.investigation_id, category=turn.category,
                                      case_id=turn.case_id, resources=turn.resources, response=turn.response,
                                      validation=turn.validation)
            self._write_investigation(turn, {"category": category, "case_id": case_id})
            return turn
        finally:
            self.tracer.end_turn()

    def _finish(self, turn: Turn, body: dict | None, reason: str | None) -> None:
        """The harness's part after the model: the response envelope, its validation and the readable report."""
        started, began = now_iso(), time.perf_counter()
        events = [asdict(e) for e in turn.events]
        turn.response = build_response(turn.investigation_id, turn.case_id, turn.category, turn.status, body, events,
                                       reason)
        turn.validation = validate(turn.response, events)
        self.tracer.record_step("validate", started, (time.perf_counter() - began) * 1000)
        model = [e for e in turn.events if e.kind == "model"]
        turn.resources = {
            "seconds": round(time.perf_counter() - self._began, 1), "model_calls": len(model),
            "tool_calls": sum(e.kind == "tool" for e in turn.events),
            "tokens_in": sum((e.tokens or {}).get("prompt", 0) for e in model),
            "tokens_out": sum((e.tokens or {}).get("completion", 0) for e in model),
            "system_prompt": (turn.prepared or {}).get("system_prompt")}
        started, began = now_iso(), time.perf_counter()
        turn.report = render(turn.question, turn.response, turn.validation, turn.resources)
        self.tracer.record_step("report", started, (time.perf_counter() - began) * 1000)

    def _write_investigation(self, turn: Turn, request: dict) -> None:
        """runs/investigations/<id>/: the response, its validation, the report, this investigation's trace and a
        summary pointing to them (the hardware monitor writes hardware/ there too)."""
        folder = self.tracer.investigation_dir
        if folder is None:
            return
        folder.mkdir(parents=True, exist_ok=True)
        dump = lambda obj: json.dumps(obj, indent=2, default=str) + "\n"  # noqa: E731
        (folder / "response.json").write_text(dump(turn.response))
        (folder / "validation.json").write_text(dump(turn.validation))
        (folder / "report.md").write_text(turn.report)
        (folder / "trace.json").write_text(dump(self.tracer.turn_records()))
        files = {"response": "response.json", "validation": "validation.json", "report": "report.md",
                 "trace": "trace.json", "hardware": "hardware/"}
        (folder / "investigation.json").write_text(dump({
            "investigation_id": turn.investigation_id, "question": turn.question, "request": request,
            "category": turn.category, "case_id": turn.case_id, "status": turn.status, "limit": turn.limit,
            "structurally_valid": turn.validation["structurally_valid"], "complete": turn.validation["complete"],
            "resources": turn.resources, "files": files}))

    def _ask(self, question: str, category: str | None, case_id: str | None) -> tuple[Turn, dict | None, str | None]:
        lim = self.limits
        self.scratchpad.clear()
        self._began = time.perf_counter()
        started = now_iso()
        state = self.model.begin(self.system_prompt)
        ms = (time.perf_counter() - self._began) * 1000
        prepared = {"system_prompt": state, "ms": round(ms, 1)}
        self.tracer.record_step("prepare", started, ms, system_prompt=state)
        self._start, self._calls, self._force, self._done, self._withheld = self.clock(), 0, None, {}, set()
        self._category, self._case, self._brief_due, self._guarded = category, case_id, False, False
        budget = f"Budget: {lim.max_model_calls} model calls; context {lim.n_ctx} tokens."
        if category is not None:  # fixed by the caller: the brief comes with the question
            first = f"{question}\n\n{brief(category, case_id, self.tools.flows)}\n\n{budget}"
        else:
            first = f"{question}\n\n{budget}"
        messages = [{"role": "system", "content": self.system_prompt}, {"role": "user", "content": first}]
        self._used = self.model.count_tokens(self.system_prompt) + self.model.count_tokens(first) + 2 * _MARGIN
        body, limit = None, None
        stopped = f"the turn stopped after {lim.max_model_calls} model calls."
        while self._calls < lim.max_model_calls:
            self._calls += 1
            forced = self._force
            started = now_iso()
            schema = answer_only_schema(self._category) if forced else action_schema(self._category)
            try:
                c = self.model.complete(messages, max_tokens=lim.max_tokens, schema=schema)
            except ContextFull as exc:
                self.tracer.record("model", "action", "error", 0.0, error=f"context window full: {exc}",
                                   started_at=started)
                stopped, limit = "the question no longer fits in the model's context window.", "context"
                break
            limit = forced or limit
            self._used = c.prompt_tokens + c.completion_tokens + _MARGIN
            messages.append({"role": "assistant", "content": c.content})
            tokens = {"prompt": c.prompt_tokens, "completion": c.completion_tokens}
            try:
                action, args, named = _parse(c.content, name_category=self._category is None)
                if forced and action != "answer":
                    raise _Rejected("Only an answer is possible now.")
                if named:
                    self._category, self._brief_due = named, action != "answer"
                if action == "answer":
                    self._guard(args, forced)
            except _Rejected as exc:
                retry = f"{exc} Reply with one JSON action: {', '.join(ACTIONS)}."
                ev = self.tracer.record("model", "action", "rejected", c.seconds * 1000, tokens=tokens,
                                        error=str(exc), result=c.content, started_at=started,
                                        to_model=lambda _ev: self._send(retry))
                messages.append({"role": "user", "content": ev.sent_to_model})
                continue
            if action == "answer":
                self.tracer.record("model", "answer", "ok", c.seconds * 1000, tokens=tokens, result=c.content,
                                   started_at=started)
                body = args
                break
            self.tracer.record("model", "action", "ok", c.seconds * 1000, tokens=tokens,
                               summary={"action": action}, result=c.content, started_at=started)
            ev = self._call_tool(action, args)
            messages.append({"role": "user", "content": ev.sent_to_model})
        about = dict(events=self.tracer.turn_events(), limit=limit, prepared=prepared,
                     investigation_id=self.tracer.investigation_id, category=self._category, case_id=case_id)
        if body is None:
            return Turn(question, f"No answer: {stopped}", "failed", **about), None, stopped
        status = "incomplete" if self._missing_tools() else "completed"
        return Turn(question, body["answer"].strip(), status, **about), body, None
