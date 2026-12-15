"""Tracing: every model call and every tool call becomes an event with an ID, its arguments, status, run time and
outcome. Events are appended to runs/chat/<session>.jsonl the moment they happen, and each answer is printed with
the events of its turn.
"""
import json
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@dataclass
class TraceEvent:
    event_id: str
    session_id: str
    turn: int
    kind: str                     # model or tool
    name: str                     # model: action/answer; tool: its name
    status: str                   # ok, error or rejected
    started_at: str
    duration_ms: float
    arguments: dict = field(default_factory=dict)
    summary: dict = field(default_factory=dict)
    tokens: dict | None = None
    error: str | None = None
    result: Any = None            # model: its response; tool: its full result
    sent_to_model: str | None = None  # the exact text that went back to the model because of this event


class Tracer:
    def __init__(self, trace_dir: Path, session_id: str | None = None, perf: Callable[[], float] = time.perf_counter):
        self.session_id = session_id or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.path = Path(trace_dir) / f"{self.session_id}.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.perf = perf
        self.turn = 0
        self._count = 0
        self._turn_events: list[TraceEvent] = []

    def _write(self, line: dict) -> None:
        with self.path.open("a") as fh:
            fh.write(json.dumps(line, default=str) + "\n")

    def start_turn(self, question: str) -> int:
        self.turn += 1
        self._turn_events = []
        self._write({"type": "turn", "session_id": self.session_id, "turn": self.turn, "question": question,
                     "at": now_iso()})
        return self.turn

    def record(self, kind: str, name: str, status: str, duration_ms: float, *, arguments: dict | None = None,
               summary: dict | None = None, tokens: dict | None = None, error: str | None = None, result=None,
               started_at: str | None = None, to_model: Callable[[TraceEvent], str] | None = None) -> TraceEvent:
        """to_model builds the text the model is sent because of this event; it is kept on the event."""
        self._count += 1
        ev = TraceEvent(f"EV-{self._count:04d}", self.session_id, self.turn, kind, name, status,
                        started_at or now_iso(), round(duration_ms, 3), dict(arguments or {}), dict(summary or {}),
                        tokens, error, result)
        if to_model is not None:
            ev.sent_to_model = to_model(ev)
        self._turn_events.append(ev)
        self._write({"type": "event", **asdict(ev)})
        return ev

    def timed_call(self, kind: str, name: str, arguments: dict, fn: Callable[[], Any],
                   summarize: Callable[[Any], dict] | None = None,
                   to_model: Callable[[TraceEvent], str] | None = None) -> TraceEvent:
        """Run fn, timing it; a failure is recorded as an error event, never raised."""
        started_at, start = now_iso(), self.perf()
        try:
            result = fn()
        except Exception as exc:  # noqa: BLE001 - a failed call is evidence, not a crash
            return self.record(kind, name, "error", (self.perf() - start) * 1000, arguments=arguments,
                               error=str(exc), started_at=started_at, to_model=to_model)
        return self.record(kind, name, "ok", (self.perf() - start) * 1000, arguments=arguments,
                           summary=summarize(result) if summarize else {}, result=result, started_at=started_at,
                           to_model=to_model)

    def turn_events(self) -> list[TraceEvent]:
        return list(self._turn_events)


def _duration(ms: float) -> str:
    return f"{ms / 1000:.2f} s" if ms >= 1000 else f"{ms:.1f} ms"


def _line(ev: TraceEvent) -> str:
    head = f"  {ev.event_id}  {ev.kind:<5}  {ev.name:<11}  {ev.status:<8}  {_duration(ev.duration_ms):>9}"
    parts = []
    if ev.tokens:
        parts.append(f"tokens in {ev.tokens.get('prompt', 0)} / out {ev.tokens.get('completion', 0)}")
    if ev.kind == "tool":
        parts.append("  ".join(f"{k}: {v}" for k, v in ev.arguments.items()))
    if "matched" in ev.summary:
        parts.append(f"-> matched {ev.summary['matched']}, returned {', '.join(ev.summary.get('returned', [])) or '-'}")
    elif ev.summary:
        parts.append("-> " + ", ".join(f"{k} {v}" for k, v in ev.summary.items()))
    if ev.error:
        parts.append(f"-> {ev.error}")
    return head + "  " + "  ".join(parts)


def _readable(text: str) -> str:
    """A payload as "<header line>\\n<JSON>" with its JSON pretty-printed; anything else unchanged."""
    head, _, body = text.partition("\n")
    try:
        return head + "\n" + json.dumps(json.loads(body), indent=2) if body else text
    except json.JSONDecodeError:
        return text


def _indent(text: str, pad: str = "        ") -> str:
    return "\n".join(pad + line for line in text.splitlines())


def format_trace(events: list[TraceEvent]) -> str:
    """One line per event, then the model's response (model events) and what went back to the model."""
    total = sum(e.duration_ms for e in events)
    out = [f"trace: {len(events)} events, {_duration(total)} in total"]
    for e in events:
        out.append(_line(e))
        if e.kind == "model" and e.result is not None:
            out.append(f"      model response: {e.result}")
        if e.sent_to_model is not None:
            out.append("      sent to model:" + ("  (JSON indented here; the model gets it compact)"
                                                  if "\n" in e.sent_to_model else ""))
            out.append(_indent(_readable(e.sent_to_model)))
    return "\n".join(out)
