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
    result: Any = None            # the full result, kept in the trace file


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
               started_at: str | None = None) -> TraceEvent:
        self._count += 1
        ev = TraceEvent(f"EV-{self._count:04d}", self.session_id, self.turn, kind, name, status,
                        started_at or now_iso(), round(duration_ms, 3), dict(arguments or {}), dict(summary or {}),
                        tokens, error, result)
        self._turn_events.append(ev)
        self._write({"type": "event", **asdict(ev)})
        return ev

    def timed_call(self, kind: str, name: str, arguments: dict, fn: Callable[[], Any],
                   summarize: Callable[[Any], dict] | None = None) -> TraceEvent:
        """Run fn, timing it; a failure is recorded as an error event, never raised."""
        started_at, start = now_iso(), self.perf()
        try:
            result = fn()
        except Exception as exc:  # noqa: BLE001 - a failed call is evidence, not a crash
            return self.record(kind, name, "error", (self.perf() - start) * 1000, arguments=arguments,
                               error=str(exc), started_at=started_at)
        return self.record(kind, name, "ok", (self.perf() - start) * 1000, arguments=arguments,
                           summary=summarize(result) if summarize else {}, result=result, started_at=started_at)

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


def format_trace(events: list[TraceEvent]) -> str:
    total = sum(e.duration_ms for e in events)
    head = f"trace: {len(events)} events, {_duration(total)} in total"
    return "\n".join([head] + [_line(e) for e in events])
