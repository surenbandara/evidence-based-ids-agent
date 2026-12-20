"""The agent loop for one question, in the ReAct pattern (Yao et al., ICLR 2023): the model writes a thought and an
action, the harness runs the action and sends back what it observed, and this repeats until the model answers.

The model calls tools (query_flows, inspect_traffic, run_detector, explain_prediction, retrieve_knowledge) in the
order it chooses, and can read the full guide to any of them with tool_guide; the system prompt only introduces them.
Every model call and tool call goes through the tracer, so each answer comes back with the events that produced it.
Tool results go back to the model labelled with their event ID (e.g. "EV-0002 query_flows result: {...}").
- query_flows: the matching flows are kept in the scratchpad under the event ID; the model gets only that ID and how
  many flows match in the whole table (total_matching) and were saved, plus their opaque IDs.
- inspect_traffic: takes a query's event ID and sends that query's flows to the model with their meanings and benign
  comparison. Results are stored for later scratchpad reads.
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
import re
import time
from dataclasses import asdict, dataclass
from typing import Callable

from system.categories import CATEGORIES, CATEGORY_NAMES, brief, case_in, cases_in
from system.detector_tool import TOOL_NAME as DETECTOR
from system.explain_tool import TOOL_NAME as EXPLAIN
from system.guide_tool import GUIDED_TOOLS, TOOL_NAME as GUIDE
from system.inspect_tool import TOOL_NAME as INSPECT
from system.jsonparse import ParseError, parse_json_object
from system.knowledge_tool import TOOL_NAME as KNOWLEDGE
from system.llm import ContextFull
from system.query_tool import TOOL_NAME as QUERY, QueryError
from system.report import render
from system.response import TEXT_CHARS, answer_schema, build_response
from system.scratchpad import Scratchpad, ScratchpadError, TOOL_NAME as READ
from system.tools import Tools
from system.trace import TraceEvent, Tracer, now_iso
from system.validator import validate

TOOLS = (QUERY, INSPECT, DETECTOR, EXPLAIN, KNOWLEDGE, READ, GUIDE)
ACTIONS = (*TOOLS, "answer")
THOUGHT_MAX_CHARS = 150  # the grammar ends the thought here: output tokens are the slowest part of a call on a CPU
# What the model writes before its action (configs/system.json reply_format). "thought": one short line.
# "plan" (experiment): free reasoning, then the remaining plan rewritten every reply. Text limits stay at or under
# 200 characters: llama.cpp crashes on longer ones, so the reasoning has no limit instead.
REPLY_FIELDS = {
    "thought": {"thought": {"type": "string", "maxLength": THOUGHT_MAX_CHARS}},
    "plan": {"reasoning": {"type": "string"},
             "plan": {"type": "array", "items": {"type": "string", "maxLength": 200}, "maxItems": 6}},
}
_STRING = {"type": "string"}
_EVENT = {"type": "string", "pattern": "^EV-[0-9]{4}$"}  # the model passed flow IDs (case-NNNNNN) as event IDs
# Each tool's arguments, and which of them the grammar makes the model write.
TOOL_ARGS: dict[str, tuple[dict, list[str]]] = {
    QUERY: ({"where": _STRING, "limit": {"type": "integer"}, "offset": {"type": "integer"}}, ["where"]),
    READ: ({"event_id": _EVENT, "offset": {"type": "integer"}, "limit": {"type": "integer"},
            "fields": {"type": "array", "items": _STRING}, "flow_id": _STRING}, []),
    INSPECT: ({"event_id": _EVENT}, ["event_id"]),
    DETECTOR: ({"event_id": _EVENT}, ["event_id"]),
    EXPLAIN: ({"query_event_id": _EVENT, "detector_event_id": _EVENT}, ["query_event_id", "detector_event_id"]),
    KNOWLEDGE: ({"keywords": {"type": "array", "items": _STRING, "minItems": 1, "maxItems": 8}}, ["keywords"]),
    GUIDE: ({"tool": {"enum": list(GUIDED_TOOLS)}}, ["tool"]),
}
_TOOL_CATEGORIES = [c for c in CATEGORY_NAMES if c != "unsupported_query"]


def _alternative(action: str, args: dict, category: dict | None = None, reply_format: str = "thought") -> dict:
    props = dict(REPLY_FIELDS[reply_format])
    if category is not None:
        props["query_category"] = category
    props |= {"action": {"const": action}, "args": args}
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


def _tool_args(action: str) -> dict:
    props, required = TOOL_ARGS[action]
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


def action_schema(category: str | None, *, allow_source_citations: bool = True, reply_format: str = "thought",
                  tools: tuple[str, ...] = TOOLS) -> dict:
    """The grammar of the model's next reply: one alternative per action, each with its own arguments.
    Before the category is known (None), the reply also names it: a tool call for a category that uses tools, or
    an answer for unsupported_query. Once it is known, the answer is that category's structured answer.
    tools: the tools the reply may call (with guide_first, those whose guide was read, and tool_guide)."""
    fmt = reply_format
    offered = [a for a in TOOLS if a in tools]
    if category is None:
        return {"oneOf": [*(_alternative(a, _tool_args(a), {"enum": _TOOL_CATEGORIES}, fmt) for a in offered),
                          answer_only_schema(None, allow_source_citations=allow_source_citations, reply_format=fmt)]}
    return {"oneOf": [*(_alternative(a, _tool_args(a), reply_format=fmt) for a in offered),
                      answer_only_schema(category, allow_source_citations=allow_source_citations, reply_format=fmt)]}


def answer_only_schema(category: str | None, *, allow_source_citations: bool = True,
                       reply_format: str = "thought") -> dict:
    """When a limit is reached, the model may only answer."""
    if category is None:
        return _alternative("answer", answer_schema("unsupported_query"), {"const": "unsupported_query"}, reply_format)
    return _alternative("answer", answer_schema(category, allow_source_citations=allow_source_citations),
                        reply_format=reply_format)


FORCED = {  # why the model's next call may only answer, as the model is told
    "calls": "This is your last model call: answer now from the evidence above, and say what is missing.",
    "time": "The time limit is reached: answer now from the evidence above, and say what is missing.",
    "context": "The context is nearly full: answer now from the evidence above, and say what is missing.",
    "repeat": "You are repeating a call you already made: answer now from the evidence above, and say what is missing.",
}
_REPEATS = 2  # duplicate calls after which the model is taken to be stuck (it once repeated one call 10 times)
_RETRIES = 1  # rejected answers in a row (no new required tool since) after which the next failing answer is final
_MARGIN = 16  # tokens the chat template adds around each message (an estimate)
_CONTEXT_MARGIN = 96  # room for message wrappers, budget notices and template estimation error
_FINAL_RESERVE = 1024  # ordinary structured answer headroom, not the configured maximum
_ACTION_RESERVE = 256  # a short JSON tool action
_MIXED_REPLY_CAP = 1536  # normal grammar permits either an action or a final answer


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


def _draft_summary(args) -> str:
    """A rejected answer in a few words, so the model knows which answer the errors are about."""
    a = args.get("assessment") if isinstance(args, dict) else None
    if isinstance(a, dict):
        return f"decision {a.get('decision')}, suspected class {a.get('suspected_class')}"
    text = (args.get("answer") or "") if isinstance(args, dict) else ""
    return f'"{text[:80]}"'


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
    A query sends its event_id, counts and opaque flow IDs; feature values stay in the scratchpad. Its counts are
    also said in words first: in Q02 and Q03 the model reported saved (10) as the count, not total_matching.
    The detector sends all its predictions, with its own event_id and its query's (both needed by
    explain_prediction). The other tools send their whole result."""
    if ev.status != "ok":
        return f"{ev.event_id} {ev.name} error: {ev.error}"
    if ev.name == GUIDE:  # not "result": the model once read a guide as a query result and invented its numbers
        tool = ev.arguments.get("tool")
        return f"{ev.event_id} guide to {tool}. Instructions only: {tool} has not run, and no flows were read.\n{ev.result}"
    if ev.name == QUERY:
        payload = {"event_id": ev.event_id, "total_matching": ev.result["matched"], "saved": len(ev.result["flows"]),
                   "flow_ids": [f["flow_id"] for f in ev.result["flows"]],
                   "offset": ev.result.get("offset", 0), "next_offset": ev.result.get("next_offset")}
        if ev.result["matched"] == 0:  # the model wrote proto = 1 AND conn_state = 5, then paged the empty result
            payload["hint"] = ("No flow matches. Coded columns hold quoted text values, listed in the system prompt; "
                               "check the condition's values. Paging cannot find more.")
    elif ev.name == DETECTOR:
        payload = {"event_id": ev.event_id, "query_event_id": ev.arguments["event_id"], "predictions": ev.result}
    elif ev.name == EXPLAIN:
        # Full grouped attributions remain in the trace and scratchpad; ordinary observations stay compact.
        payload = [{k: v for k, v in row.items() if k != "all_features"} for row in ev.result]
    else:
        payload = ev.result
    words = ""
    if ev.name == QUERY:
        words = f" {payload['total_matching']} flows in the whole table match this condition (total_matching)."
        if payload["saved"]:
            words += f" This page (offset {payload['offset']}) saved {payload['saved']} of them, listed in flow_ids."
    return f"{ev.event_id} {ev.name} result:{words}\n{json.dumps(payload, separators=(',', ':'))}"


# Context compaction (compact_at): one model call writes notes in this small grammar; Python writes the event index.
NOTES_SCHEMA = {"type": "object", "properties": {
    "notes": {"type": "array", "maxItems": 6, "items": {
        "type": "object", "properties": {"finding": {"type": "string", "maxLength": 200},
                                         "evidence_ids": {"type": "array", "items": _EVENT, "maxItems": 4}},
        "required": ["finding", "evidence_ids"], "additionalProperties": False}},
    "plan": {"type": "array", "items": {"type": "string", "maxLength": 200}, "maxItems": 6}},
    "required": ["notes", "plan"], "additionalProperties": False}
NOTES_REQUEST = ("The context is nearly full, so the conversation so far will be replaced by a checkpoint. The system "
                 "keeps every result in the scratchpad and lists each event in the checkpoint. Write notes for "
                 "yourself: the findings so far, each with the event IDs of the results it rests on, and the plan: "
                 "the steps still to do.")
_NOTES_TOKENS = 600
_KEEP_LAST_TOKENS = 800  # the newest message is kept through compaction up to this size


def _event_summary(ev: TraceEvent) -> dict | list:
    """A tool event's key numbers for a checkpoint, written by Python from the result (never by the model)."""
    if ev.status != "ok":
        return {"error": (ev.error or "")[:160]}
    r = ev.result
    if ev.name == QUERY:
        return {"total_matching": r["matched"], "saved": len(r["flows"]), "flow_ids": [f["flow_id"] for f in r["flows"]]}
    if ev.name == DETECTOR:
        return [{"flow_id": p["flow_id"], "predicted": max((k for k in p if k != "flow_id"), key=lambda k: p[k]),
                 "score": max(v for k, v in p.items() if k != "flow_id")} for p in r]
    if ev.name == EXPLAIN:
        return [{"flow_id": x["flow_id"], "class": x["class"], "score": x["score"], "top_features": x["features"][:3]}
                for x in r]
    if ev.name == INSPECT:
        return [{"flow_id": x.get("flow_id"), "unusual": (x.get("benign_comparison") or {}).get("unusual", [])[:5]}
                for x in r]
    if ev.name == KNOWLEDGE:
        return [{"passage_id": p.get("passage_id"), "title": p.get("title")} for p in r]
    if ev.name == READ:
        return {"source_event_id": r.get("source_event_id"), "rows": len(r.get("rows", []))}
    if ev.name == GUIDE:
        return {"guide_to": ev.arguments.get("tool"), "note": "instructions only, not evidence"}
    return {}


def _query_summary(result: dict) -> dict:
    return {"matched": result["matched"], "returned": [f["flow_id"] for f in result["flows"]]}


class Agent:
    def __init__(self, model, tracer: Tracer, tools: Tools, *, system_prompt: str, limits: Limits,
                 default_limit: int, clock: Callable[[], float] = time.monotonic, reply_format: str = "thought",
                 guide_first: bool = False, diagnostic: str | None = None, compact_at: float | None = None) -> None:
        self.model, self.tracer, self.tools = model, tracer, tools
        self.system_prompt, self.limits, self.default_limit, self.clock = system_prompt, limits, default_limit, clock
        self.reply_format = reply_format
        self.guide_first = guide_first  # a tool is offered only after its guide was read in this investigation
        self.diagnostic = diagnostic  # what a diagnostic run removes (tools.DIAGNOSTICS); None for a standard run
        self.compact_at = compact_at  # compact the conversation when the context is fuller than this share; None: never
        self.scratchpad = Scratchpad()

    def _arguments(self, action: str, args: dict) -> dict:
        """The call as it is run and traced (a query without a limit gets the default one)."""
        if action == QUERY:
            return {"where": args.get("where"), "limit": args.get("limit", self.default_limit), "offset": args.get("offset", 0)}
        if action == READ:
            return {"event_id": args.get("event_id"), "offset": args.get("offset", 0),
                    "limit": args.get("limit", 3), "fields": args.get("fields"), "flow_id": args.get("flow_id")}
        return {name: args.get(name) for name in TOOL_ARGS[action][0]}

    def _query(self, where, limit, offset=0) -> dict:
        """Reject guessed or placeholder flow IDs before touching the database."""
        if isinstance(where, str):
            for token in re.findall(r"\bcase-[A-Za-z0-9_]+", where, re.IGNORECASE):
                if not re.fullmatch(r"case-[0-9]{6}", token, re.IGNORECASE) or token.lower() not in self._known_ids:
                    raise QueryError("Unverified flow ID. Query observed fields first and use only a flow ID "
                                     "provided in the request or returned by a successful query.")
        return self.tools.flows.run(where, limit, offset)

    def _run_tool(self, action: str, call: dict) -> TraceEvent:
        send = lambda ev: self._send(_observation(ev), ev)  # noqa: E731
        if action == QUERY:
            ev = self.tracer.timed_call("tool", QUERY, call, lambda: self._query(call["where"], call["limit"], call["offset"]),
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
        if action == READ:
            return self.tracer.timed_call("tool", READ, call, lambda: self.scratchpad.read(**call), to_model=send)
        if action == INSPECT:
            source = call["event_id"]
            ev = self.tracer.timed_call("tool", INSPECT, call,
                                          lambda: self.tools.inspector.inspect(self.scratchpad.flows(source)),
                                          summarize=lambda r: {"source": source, "flows": len(r)}, to_model=send)
            if ev.status == "ok":
                self.scratchpad.put(ev.event_id, INSPECT, ev.result, source=source)
            return ev
        if action == EXPLAIN:
            ev = self.tracer.timed_call(
                "tool", EXPLAIN, call, lambda: self._explain(**call),
                summarize=lambda r: {"query": call["query_event_id"], "detector": call["detector_event_id"],
                                     "flows": len(r)},
                to_model=send)
            if ev.status == "ok":
                self.scratchpad.put(ev.event_id, EXPLAIN, ev.result, source=call["query_event_id"])
            return ev
        if action == GUIDE:
            return self.tracer.timed_call("tool", GUIDE, call, lambda: self.tools.guides.read(call["tool"]),
                                          summarize=lambda r: {"tool": call["tool"]}, to_model=send)
        keywords = call["keywords"]
        ev = self.tracer.timed_call("tool", KNOWLEDGE, call, lambda: self.tools.knowledge.search(keywords),
                                      summarize=lambda r: {"keywords": keywords,
                                                           "passages": [p["passage_id"] for p in r]},
                                      to_model=send)
        if ev.status == "ok":
            self.scratchpad.put(ev.event_id, KNOWLEDGE, ev.result)
        return ev

    def _call_tool(self, action: str, args: dict) -> TraceEvent:
        """Run the call, unless the model already made it in this question."""
        call = self._arguments(action, args)
        key = json.dumps([action, call], sort_keys=True, default=str)
        earlier = self._done.get(key)
        if earlier is None:
            ev = self._run_tool(action, call)
            self._done[key] = ev
            return ev
        self._repeats += 1
        self._stuck = self._repeats >= _REPEATS
        if earlier.status != "ok":
            error = (f"you already made this call as {earlier.event_id} and it failed ({earlier.error}); "
                     "change the call or answer")
        elif earlier.event_id in self._withheld:
            error = (f"you already made this call as {earlier.event_id} and its result was too large to show; "
                     "make a smaller call")
        else:
            error = f"you already made this call as {earlier.event_id}; its result is above, use it"
            missing = self._missing_tools() if self._told_missing else []
            if missing:  # the evaluation's model re-ran a tool it had instead of the one it was told it lacked
                error += f". Not called yet: {', '.join(missing)}; call {missing[0]} next"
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
        # Include a pending category brief before deciding whether an observation fits.
        pending_brief = (brief(self._category, self._case, self.tools.flows) if self._brief_due else "")
        brief_size = self.model.count_tokens(pending_brief) if pending_brief else 0
        room = lim.n_ctx - self._used - _CONTEXT_MARGIN - brief_size
        if ev is not None and ev.status == "ok" and size + min(lim.max_tokens, _FINAL_RESERVE) > room:
            self._withheld.add(ev.event_id)
            text = (f"{ev.event_id} {ev.name} result is too large to show: about {size} tokens, and {room} tokens of "
                    "context are left. Read the saved result with read_scratchpad using its event ID and a smaller page, "
                    "or make a smaller query.")
        if ev is not None and ev.status == "ok" and ev.name == QUERY and ev.event_id not in self._withheld:
            returned = [f["flow_id"] for f in ev.result["flows"]]
            # A single ID must be explicitly selected after discovery; a limited sample is not a target.
            where = ev.arguments.get("where", "")
            match = re.fullmatch(r"""\s*flow_id\s*=\s*(['"])(case-[0-9]{6})\1\s*""", where, re.IGNORECASE)
            if (self._case is None and self._category and CATEGORIES[self._category].needs_case
                    and match and match.group(2).lower() in self._known_ids
                    and ev.result["matched"] == 1 and returned == [match.group(2).lower()]):
                self._case = returned[0]
                text += f"\nSelected target flow: {self._case}. Use this query's event for its final assessment."
            self._known_ids.update(returned)
        if ev is not None and ev.status == "ok" and ev.name == READ and ev.event_id not in self._withheld:
            result = ev.result
            if result.get("source_tool") == QUERY:
                self._known_ids.update(r["flow_id"] for r in result.get("rows", []) if "flow_id" in r)
            if ev.arguments.get("fields") is None and result.get("source_event_id"):
                self._read_rows.setdefault(result["source_event_id"], set()).update(
                    r.get("flow_id") or r.get("passage_id") for r in result.get("rows", []))
        # The category was named in the reply before: its brief comes with the next real result, not with a guide
        # (the model read the brief's "findings: up to 5" in a guide as "up to 5 flows matching").
        if self._brief_due and not (ev is not None and ev.name == GUIDE):
            text = f"{text}\n\n{pending_brief}"
            self._brief_due = False
        size = self.model.count_tokens(text)
        self._used += size + _MARGIN
        left = lim.max_model_calls - self._calls
        budget = f"Budget: {left} of {lim.max_model_calls} model calls left; context {self._used} of {lim.n_ctx} tokens used."
        self._used += self.model.count_tokens(budget)
        # A repeat forces an answer, except while required tools are missing and the model was told so: that answer
        # could only fail (cases 001 and 003 of the first evaluation run stopped after 8 of 20 calls this way).
        repeat = self._stuck and left > 0 and not (self._told_missing and self._missing_tools())
        self._force = self._limit_reached(left) or ("repeat" if repeat else None)
        return f"{text}\n{budget}" + (f"\n{FORCED[self._force]}" if self._force else "")

    def _should_compact(self) -> bool:
        """Compact when the context is fuller than compact_at, a tool result arrived since the last checkpoint, and
        the notes call still leaves two calls (an answer is never forced by compaction itself)."""
        # A nearly full context compacts first; only another limit (or a context still full after it) forces an
        # answer. Rejected drafts once jumped the context from below compact_at straight past "nearly full".
        if self.compact_at is None or self._force not in (None, "context") or self._calls + 3 > self.limits.max_model_calls:
            return False
        done = sum(e.kind == "tool" and e.status == "ok" for e in self.tracer.turn_events())
        return done > self._compacted_tools and self._used > self.compact_at * self.limits.n_ctx

    def _compact(self, messages: list[dict]) -> None:
        """Replace the conversation by the question and a checkpoint: an index of every tool event with its key
        numbers (Python), and the model's notes and plan (one model call, its event IDs checked). The scratchpad and
        the event IDs are unchanged, so read_scratchpad and the validator work as before."""
        self._calls += 1
        self._compactions += 1
        started, before = now_iso(), self._used
        events = [e for e in self.tracer.turn_events() if e.kind == "tool"]
        real = {e.event_id for e in events if e.status == "ok"}
        notes, plan, dropped, error, c = [], [], [], None, None
        try:
            c = self.model.complete(messages + [{"role": "user", "content": NOTES_REQUEST}], max_tokens=_NOTES_TOKENS,
                                    schema=NOTES_SCHEMA)
            reply = json.loads(c.content)
            for n in reply["notes"]:
                notes.append({"finding": n["finding"], "evidence_ids": [i for i in n["evidence_ids"] if i in real]})
                dropped += [i for i in n["evidence_ids"] if i not in real]
            plan = list(reply["plan"])
        except (ContextFull, ValueError, KeyError, TypeError) as exc:
            notes, plan, dropped, error = [], [], [], f"the notes call failed ({exc}); the checkpoint has the event index only"
        checkpoint = {"checkpoint": self._compactions, "question": self._question, "category": self._category,
                      "case_id": self._case, "plan": plan, "notes": notes,
                      "events": [{"event_id": e.event_id, "tool": e.name, "status": e.status, "args": e.arguments,
                                  "summary": _event_summary(e), "in_scratchpad": e.event_id in self.scratchpad}
                                 for e in events]}
        text = (f"{self._first}\n\nCheckpoint {self._compactions}: the conversation so far was replaced by this summary "
                "to free context. Every result is still saved in the scratchpad under its event ID; read_scratchpad "
                f"gets it back.\n{json.dumps(checkpoint, separators=(',', ':'), default=str)}")
        if self._category is not None and not self._brief_due:
            text += f"\n\n{brief(self._category, self._case, self.tools.flows)}"
        # The newest message may still need acting on (in Q16 it was a rejection naming the IDs to cite); a long
        # tool result is not repeated, its key numbers are in the event index.
        last = messages[-1] if len(messages) > 2 and messages[-1]["role"] == "user" else None
        if last is not None:
            kept = (last["content"] if self.model.count_tokens(last["content"]) <= _KEEP_LAST_TOKENS else
                    "(a tool result too long to repeat; its key numbers are in the event index above)")
            text += f"\n\nThe last message before this checkpoint, still to act on:\n{kept}"
        messages[:] = [{"role": "system", "content": self.system_prompt}, {"role": "user", "content": text}]
        self._used = self.model.count_tokens(self.system_prompt) + self.model.count_tokens(text) + 2 * _MARGIN
        self._compacted_tools = len(real)
        name = None
        folder = self.tracer.investigation_dir
        if folder is not None:
            folder.mkdir(parents=True, exist_ok=True)
            name = f"checkpoint-{self._compactions}.json"
            (folder / name).write_text(json.dumps(checkpoint, indent=1, default=str))
        self.tracer.record("model", "compact", "error" if error else "ok", (c.seconds * 1000) if c else 0.0,
                           tokens={"prompt": c.prompt_tokens, "completion": c.completion_tokens} if c else None,
                           error=error, result=c.content if c else None, started_at=started,
                           summary={"file": name, "context_before": int(before), "context_after": int(self._used),
                                    "events": len(events), "dropped_evidence_ids": dropped})

    def _limit_reached(self, calls_left: int) -> str | None:
        lim = self.limits
        if calls_left <= 0:
            return None
        if calls_left == 1:
            return "calls"
        if self.clock() - self._start >= lim.max_seconds:
            return "time"
        reserve = min(lim.max_tokens, _FINAL_RESERVE) + min(lim.max_tokens, _ACTION_RESERVE)
        if lim.n_ctx - self._used < reserve + _CONTEXT_MARGIN:
            return "context"
        return None

    def _required_done(self) -> int:
        """How many of the category's required tools have succeeded so far."""
        if not self._category:
            return 0
        return len(CATEGORIES[self._category].required_tools) - len(self._missing_tools())

    def _missing_tools(self) -> list[str]:
        """The category's required tools that have not succeeded yet in this investigation."""
        done = set()
        needs_target = self._category and CATEGORIES[self._category].needs_case
        for e in self.tracer.turn_events():
            if e.kind != "tool" or e.status != "ok":
                continue
            if needs_target and e.name in (QUERY, INSPECT, DETECTOR, EXPLAIN):
                rows = e.result.get("flows", []) if e.name == QUERY else e.result
                if self._case is None or not any(r.get("flow_id") == self._case for r in rows):
                    continue
            if e.event_id in self._withheld:
                retrieved = self._read_rows.get(e.event_id, set())
                if e.name == KNOWLEDGE:
                    if not retrieved:
                        continue
                elif e.name in (QUERY, INSPECT, DETECTOR, EXPLAIN) and self._case not in retrieved:
                    continue
            if e.name == KNOWLEDGE and not e.result:
                continue
            done.add(e.name)
        return [t for t in CATEGORIES[self._category].required_tools if t not in done] if self._category else []

    def _guard(self, args: dict, forced: str | None) -> None:
        """Give the model a chance to correct an ungrounded answer before accepting it."""
        if self._category not in ("full_investigation", "prediction_explanation", "evidence_summary"):
            return
        missing = self._missing_tools()
        a = args.get("assessment") or {}
        definitive = a.get("decision") in ("benign", "attack")
        if definitive and (missing or self._case is None):
            # "Missing tools: X" was read as "X is not available" ("No additional evidence from retrieve_knowledge is
            # available"), so the model resent its answer; this says the tools work and which one to call.
            self._told_missing = bool(missing)
            parts = []
            if self._case is None:
                parts.append("A definitive decision needs the selected flow from the flow table, and there is none")
            if missing:
                parts.append("A definitive decision needs a successful result from every required tool, and this "
                             f"investigation has none yet from: {', '.join(missing)}. These tools are available: "
                             f"call {missing[0]} next, then answer again")
            raise _Rejected(". ".join(parts) + ". If a tool cannot give a result, answer insufficient_evidence.")
        status = "incomplete" if missing or self._case is None else "completed"
        events = [asdict(e) for e in self.tracer.turn_events()]
        response = build_response(self.tracer.investigation_id, self._case, self._category, status, args, events)
        result = validate(response, events)
        errors = result["structural_validation"]["errors"] + result["schema_validation"]["errors"]
        if not result["evidence_validation"]["passed"]:
            errors.append("unresolved evidence references or uncited claims")
        if not result["source_validation"]["passed"]:
            errors.append("unresolved knowledge citations")
        if errors:
            shown = errors[:4]
            fixes = [h for h in (self._fix_hint(e) for e in shown) if h]
            raise _Rejected("Correct the evidence/answer before concluding: " + "; ".join(shown)
                            + (". To fix: " + "; ".join(fixes) if fixes else "") + ". " + self._citable()
                            + " read_scratchpad shows any of them again before you answer.")

    def _cited_results(self) -> dict[str, list]:
        """This investigation's successful results the answer may cite, by tool: event IDs of flow tools that cover
        the case (all of them when no case is set), and each retrieval with its passage IDs."""
        out: dict[str, list] = {}
        for e in self.tracer.turn_events():
            if e.kind != "tool" or e.status != "ok":
                continue
            if e.name == KNOWLEDGE and e.result:
                out.setdefault(KNOWLEDGE, []).append((e.event_id, [x["passage_id"] for x in e.result]))
            elif e.name in (QUERY, INSPECT, DETECTOR, EXPLAIN):
                rows = e.result.get("flows", []) if e.name == QUERY else e.result
                if self._case is None or any(r.get("flow_id") == self._case for r in rows):
                    out.setdefault(e.name, []).append(e.event_id)
        return out

    def _citable(self) -> str:
        """The rejection's list of what can be cited (Q16 resent an answer the rejection did not say how to fix)."""
        parts = []
        for tool, items in self._cited_results().items():
            if tool == KNOWLEDGE:
                parts += [f"{tool} {eid} (passages {', '.join(pids)})" for eid, pids in items]
            else:
                parts.append(f"{tool} {', '.join(items)}" + (f" ({self._case})" if self._case else ""))
        return "Results you can cite: " + ("; ".join(parts) if parts else "none") + "."

    def _fix_hint(self, error: str) -> str | None:
        """What to change for one validation error, naming the event IDs (None when the error says it already)."""
        results = self._cited_results()
        case = self._case or "the case"
        m = re.match(r"(model_explanation\[\d+\]): cite inspection confirming", error)
        if m:
            ids = results.get(INSPECT)
            return (f"add {', '.join(ids)} (the inspect_traffic result for {case}) to {m.group(1)}.evidence_ids" if ids
                    else f"call inspect_traffic on {case}'s query, then cite it in {m.group(1)}.evidence_ids")
        m = re.match(r"(assessment\.scientific_justification\[\d+\]) cites no passage", error)
        if m:
            if not results.get(KNOWLEDGE):
                return f"remove {m.group(1)}: no passages were retrieved"
            eid, pids = results[KNOWLEDGE][-1]
            return (f'give {m.group(1)} source_citations [{{"evidence_id": "{eid}", "passage_id": one of '
                    f'{", ".join(pids)}}}] for a passage that supports it, or remove it')
        m = re.match(r"definitive decision requires (observed_behaviour|scientific_justification)$", error)
        if m and m.group(1) == "scientific_justification":
            if not results.get(KNOWLEDGE):
                return "call retrieve_knowledge, then fill assessment.scientific_justification with claims citing it"
            eid, pids = results[KNOWLEDGE][-1]
            return (f"fill assessment.scientific_justification with claims citing {eid} (source_citations with "
                    f"passage_id one of {', '.join(pids)})")
        if m:
            ids = results.get(INSPECT)
            return (f"fill assessment.observed_behaviour with claims citing {', '.join(ids)} (the inspect_traffic result)"
                    if ids else "call inspect_traffic, then fill assessment.observed_behaviour with claims citing it")
        m = re.match(r"(\S+) cites no (\w+) result", error)
        if m and results.get(m.group(2)):
            return f"add {', '.join(results[m.group(2)])} to {m.group(1)}.evidence_ids"
        return None

    def _insufficient_body(self, reason: str) -> dict:
        """Safe deterministic fallback when a forced response cannot be validated."""
        missing = self._missing_tools()
        body = {"limitations": ["The model could not produce a validated answer within the remaining budget.",
                                f"Stopped: {reason}"[:TEXT_CHARS]],  # why, for the report
                "answer": "Insufficient verified evidence to answer the investigation."}
        if self._category == "unsupported_query":
            return body
        body["missing_evidence"] = (["Missing required evidence: " + ", ".join(missing)] if missing else []) + [
            "A validated final answer is unavailable."]
        if self._category == "full_investigation":
            body["assessment"] = {"model_prediction": None, "observed_behaviour": [],
                "model_explanation": [], "scientific_justification": [], "conflicting_evidence": [],
                "alternative_explanations": [], "decision": "insufficient_evidence",
                "suspected_class": None, "severity": "none", "uncertainty": "Not established",
                "recommended_response": "Collect the missing evidence before concluding."}
        else:
            body["findings"] = []
            if self._category in ("prediction_explanation", "evidence_summary"):
                body["model_prediction"] = None
                body["model_explanation"] = []
        return body

    def ask(self, question: str, category: str | None = None, case_id: str | None = None) -> Turn:
        """One investigation. category and case_id are what the caller fixes (--category, --case); otherwise the model
        names the category in its first reply and the case is read from the question."""
        if category is not None and category not in CATEGORIES:
            raise ValueError(f"unknown category {category!r}; use one of {', '.join(CATEGORY_NAMES)}")
        if case_id is not None:
            if not re.fullmatch(r"case-[0-9]{6}", case_id, re.IGNORECASE):
                raise ValueError("--case must be an actual six-digit flow ID, not a placeholder.")
            case_id = case_id.lower()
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
        if turn.status == "completed" and not turn.validation["complete"]:
            # Keep the original claims and validation errors for audit, but do not report an unverified answer as complete.
            turn.status = "incomplete"
            turn.response["status"] = "incomplete"
            turn.validation["status"] = "incomplete"
        if turn.status != "failed" and not turn.validation["structurally_valid"]:
            turn.answer = "Evidence validation failed; the generated answer is an unverified draft. " + turn.answer
            turn.response["answer"] = turn.answer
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
        if self.diagnostic:  # labelled under the title, so the run is never read as a standard investigation
            title, rest = turn.report.split("\n", 1)
            turn.report = (f"{title}\n\n**Diagnostic run:** {self.diagnostic}. Not a standard investigation.\n"
                           f"{rest}")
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
            "resources": turn.resources, "diagnostic": self.diagnostic, "files": files}))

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
        self._told_missing, self._rejected_answers, self._progress = False, 0, 0
        self._read_rows = {}
        self._repeats, self._stuck = 0, False
        self._guided: set[str] = set()  # tools whose guide was read in this investigation
        self._known_ids = cases_in(question)
        if case_id is not None:
            self._known_ids.add(case_id)
        target = (f"Explicit target flow: {case_id}." if case_id else
                  "No flow ID was supplied. Discover flows if the question needs them; never guess an ID.")
        question_context = f"{question}\n\n{target}"
        budget = f"Budget: {lim.max_model_calls} model calls; context {lim.n_ctx} tokens."
        if category is not None:  # fixed by the caller: the brief comes with the question
            first = f"{question_context}\n\n{brief(category, case_id, self.tools.flows)}\n\n{budget}"
        else:
            first = f"{question_context}\n\n{budget}"
        messages = [{"role": "system", "content": self.system_prompt}, {"role": "user", "content": first}]
        self._question, self._first, self._compactions, self._compacted_tools = question, first, 0, 0
        self._used = self.model.count_tokens(self.system_prompt) + self.model.count_tokens(first) + 2 * _MARGIN
        body, limit, fallback = None, None, False
        stopped = f"the turn stopped after {lim.max_model_calls} model calls."
        while self._calls < lim.max_model_calls:
            if self._should_compact():
                self._compact(messages)
                if self._force == "context":
                    self._force = self._limit_reached(lim.max_model_calls - self._calls)
            self._calls += 1
            forced = self._force
            started = now_iso()
            # Only nonempty, successful retrievals in this turn can supply knowledge citations.
            # If an observation was withheld, require an actual scratchpad read of its passages.
            allow_source_citations = any(
                e.kind == "tool" and e.name == KNOWLEDGE and e.status == "ok" and e.result
                and (e.event_id not in self._withheld or self._read_rows.get(e.event_id))
                for e in self.tracer.turn_events()
            )
            if forced:
                schema = answer_only_schema(self._category, allow_source_citations=allow_source_citations,
                                            reply_format=self.reply_format)
            else:
                tools = (TOOLS if not self.guide_first
                         else tuple(t for t in TOOLS if t == GUIDE or t in self._guided))
                schema = action_schema(self._category, allow_source_citations=allow_source_citations,
                                       reply_format=self.reply_format, tools=tools)
            # max_tokens is a ceiling, not a reservation for every tool action.
            reply_room = lim.n_ctx - self._used - _CONTEXT_MARGIN
            if reply_room <= 0:
                stopped, limit = "no context space remains for a reply.", "context"
                if self._category is not None:
                    body, fallback = self._insufficient_body(stopped), True
                break
            reply_cap = min(lim.max_tokens, reply_room)
            if not forced:
                reply_cap = min(reply_cap, _MIXED_REPLY_CAP)
            try:
                c = self.model.complete(messages, max_tokens=reply_cap, schema=schema)
            except ContextFull as exc:
                self.tracer.record("model", "action", "error", 0.0, error=f"context window full: {exc}",
                                   started_at=started)
                stopped, limit = "the question no longer fits in the model's context window.", "context"
                if self._category is not None:
                    body, fallback = self._insufficient_body(stopped), True
                break
            limit = forced or limit
            self._used = c.prompt_tokens + c.completion_tokens + _MARGIN
            messages.append({"role": "assistant", "content": c.content})
            tokens = {"prompt": c.prompt_tokens, "completion": c.completion_tokens}
            action, args = None, None
            try:
                action, args, named = _parse(c.content, name_category=self._category is None)
                if forced and action != "answer":
                    raise _Rejected("Only an answer is possible now.")
                if named:
                    self._category, self._brief_due = named, action != "answer"
                if action == "answer":
                    self._guard(args, forced)
            except _Rejected as exc:
                final = bool(forced)
                if action == "answer":
                    progress = self._required_done()
                    if progress > self._progress:  # a new required tool succeeded: two more tries
                        self._progress, self._rejected_answers = progress, 0
                    self._rejected_answers += 1
                    final = final or self._rejected_answers > _RETRIES
                    if final and not (self._missing_tools() or self._case is None):
                        # every required tool ran: the model's own answer stands, and validation marks it not valid
                        self.tracer.record("model", "answer", "ok", c.seconds * 1000, tokens=tokens, result=c.content,
                                           started_at=started,
                                           summary={"retries": self._rejected_answers - 1, "not_valid": str(exc)})
                        body = args
                        break
                if final and self._category is not None:
                    self.tracer.record("model", "action", "rejected", c.seconds * 1000, tokens=tokens,
                                       error=str(exc), result=c.content, started_at=started)
                    body, fallback = self._insufficient_body(str(exc)), True
                    break
                # The trace keeps the whole reply; the conversation does not: the model copied a rejected answer
                # up to 9 times, and each one took 700-1,200 tokens of context.
                messages[-1] = {"role": "assistant",
                                "content": "(my answer, not accepted: see below)" if action == "answer"
                                else "(my reply, not accepted: see below)"}
                said = f"Your answer ({_draft_summary(args)}) was not accepted. " if action == "answer" else ""
                retry = f"{said}{exc} Reply with one JSON action: {', '.join(ACTIONS)}."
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
            if action == GUIDE and ev.status == "ok":
                self._guided.add(args.get("tool"))
            messages.append({"role": "user", "content": ev.sent_to_model})
        about = dict(events=self.tracer.turn_events(), limit=limit, prepared=prepared,
                     investigation_id=self.tracer.investigation_id, category=self._category, case_id=self._case)
        if body is None:
            return Turn(question, f"No answer: {stopped}", "failed", **about), None, stopped
        unresolved_target = (self._category in CATEGORIES and CATEGORIES[self._category].needs_case
                             and self._case is None)
        status = "incomplete" if fallback or self._missing_tools() or unresolved_target else "completed"
        return Turn(question, body["answer"].strip(), status, **about), body, None
