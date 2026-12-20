"""Replay a session: ask its questions again with the settings it recorded, and say for each question whether every
step and the answer came out the same.

    ./run.sh replay runs/chat/<session>.jsonl [--config configs/system.json]
    python -m system.replay runs/chat/<session>.jsonl

Paths come from the config; the settings that change replies (seed, threads, context, sampling, limits) come from
the trace's session record, and each question's fixed category and case (if any) from its turn record. Inputs that changed since the run (prompt, guides, flow database, detector, knowledge,
model, code, libraries) are named first: with any of them, differences are expected. Steps are compared on what
they did (action, arguments, status, the model's exact response), not on how long they took. The new run's trace
goes to runs/replay/. Exit status: 0 if every question was reproduced, 1 if one differs, 2 if the trace cannot be
replayed.
"""
import argparse
import dataclasses
import json
from pathlib import Path

from system.agent import Agent, Limits
from system.config import ROOT, load_config
from system.manifest import build_manifest, changes
from system.tools import Tools
from system.trace import Tracer


@dataclasses.dataclass
class RecordedTurn:
    question: str
    events: list[dict]
    answer: str | None
    request: dict | None = None  # what the run fixed: {"category", "case_id"}


def read_trace(path: Path) -> tuple[dict | None, list[RecordedTurn]]:
    session, turns = None, []
    for line in Path(path).read_text().splitlines():
        record = json.loads(line)
        if record["type"] == "session":
            session = record
        elif record["type"] == "turn":
            turns.append(RecordedTurn(record["question"], [], None, record.get("request")))
        elif record["type"] == "event" and turns:
            turns[-1].events.append(record)
        elif record["type"] == "answer" and turns:
            turns[-1].answer = record["answer"]
    return session, turns


def _step(ev: dict) -> tuple:
    """What a step did: for a model call its exact response, for a tool call its arguments and outcome."""
    outcome = ev["result"] if ev["kind"] == "model" else (ev["summary"], ev["error"])
    return ev["event_id"], ev["kind"], ev["name"], ev["status"], ev["arguments"], outcome


def _describe(step: tuple | None) -> str:
    if step is None:
        return "nothing"
    _, kind, name, status, arguments, outcome = step
    text = f"model response {outcome}" if kind == "model" else f"{name} {json.dumps(arguments)} {status}"
    return text if len(text) <= 240 else text[:237] + "..."


def compare(recorded: RecordedTurn, events: list[dict], answer: str) -> str | None:
    """None if the question was reproduced, else where it first differs."""
    old, new = [_step(e) for e in recorded.events], [_step(e) for e in events]
    for i in range(max(len(old), len(new))):
        a, b = (old[i] if i < len(old) else None), (new[i] if i < len(new) else None)
        if a != b:
            where = (a or b)[0]
            return f"differs at {where}: was {_describe(a)}; now {_describe(b)}"
    if recorded.answer != answer:
        return "differs in the answer text"
    return None


def main(argv: list[str] | None = None, model=None) -> int:
    p = argparse.ArgumentParser(description="Replay a session's questions and check they come out the same.")
    p.add_argument("trace", help="a trace file, e.g. runs/chat/<session>.jsonl")
    p.add_argument("--config", default=str(ROOT / "configs" / "system.json"))
    a = p.parse_args(argv)
    path = Path(a.trace)
    session, turns = read_trace(path)
    if session is None:
        print(f"{path}: no session record; only traces written since replay was added can be replayed")
        return 2
    cfg = dataclasses.replace(load_config(a.config), **session["settings"])
    tools = Tools.from_config(cfg)
    prompt = cfg.prompt_path.read_text()
    current = build_manifest(cfg, tools.detector.model_id, prompt)
    for change in changes(session, current):
        print(f"warning: {change}")
    if model is None:
        from system.llm import LlamaChatModel
        print(f"loading {cfg.model_path.name} ...")
        model = LlamaChatModel.from_config(cfg)
    tracer = Tracer(cfg.trace_dir.parent / "replay")
    tracer.write_session({**current, "replay_of": str(path)})
    agent = Agent(model, tracer, tools, system_prompt=prompt, limits=Limits.from_config(cfg),
                  default_limit=cfg.default_limit, reply_format=cfg.reply_format, guide_first=cfg.guide_first,
                  compact_at=cfg.compact_at)
    print(f"replaying {len(turns)} questions from {path} with its recorded settings")
    reproduced = 0
    for i, recorded in enumerate(turns, start=1):
        turn = agent.ask(recorded.question, **(recorded.request or {}))
        events = [dataclasses.asdict(e) for e in turn.events]
        difference = compare(recorded, events, turn.answer)
        reproduced += difference is None
        print(f"question {i}: {difference or f'same ({len(events)} events, same answer)'}")
    print(f"{reproduced} of {len(turns)} questions reproduced; new trace: {tracer.path}")
    return 0 if reproduced == len(turns) else 1


if __name__ == "__main__":
    raise SystemExit(main())
