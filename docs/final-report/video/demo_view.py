"""The full-screen view recorded for the demo video (Part 5), started by record-baseline.sh.

It shows the model and the machine, the held-out case, each trace event as the system records it (call ID, tool,
arguments, the evidence that went back to the model) and, when the investigation ends, its report. It only reads
what the running system writes: the console log, runs/chat/<session>.jsonl and the investigation folder. It never
reads labels or evaluator files, and it does not change the run: the system writes these files anyway.

    .venv/bin/python docs/final-report/video/demo_view.py --console LOG --out DIR "question"
"""
import argparse
import json
import os
import platform
import shutil
import textwrap
import time
from dataclasses import fields
from datetime import datetime
from importlib.metadata import version
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
from system.trace import TraceEvent, _line, _readable  # noqa: E402  the system's own trace formatting

BOLD, CYAN, GREEN, YELLOW, RED, DIM, END = "\033[1m", "\033[36m", "\033[32m", "\033[33m", "\033[31m", "\033[2m", "\033[0m"
STATUS = {"ok": GREEN, "rejected": YELLOW, "error": RED}
EVIDENCE_LINES = 22  # lines of each result shown; the trace keeps all of it
WIDTH = shutil.get_terminal_size((140, 40)).columns


def say(text: str = "", color: str = "", indent: str = "") -> None:
    for line in text.splitlines() or [""]:
        for part in textwrap.wrap(line, WIDTH - len(indent) - 1, subsequent_indent="  ") or [""]:
            print(f"{indent}{color}{part}{END if color else ''}", flush=True)


def heading(text: str) -> None:
    print(flush=True)
    say(f"=== {text} ===", BOLD + CYAN)


def follow(path: Path, stop):
    """Lines appended to path, as they are written, until stop() is true and nothing new has come."""
    while not path.exists():
        time.sleep(0.5)
    with path.open() as fh:
        buffer = ""
        while True:
            chunk = fh.readline()
            if chunk:
                buffer += chunk
                if buffer.endswith("\n"):
                    yield buffer.rstrip("\n")
                    buffer = ""
                continue
            if stop():
                return
            time.sleep(0.5)


def environment() -> None:
    cfg = json.loads((ROOT / "configs" / "system.json").read_text())
    cpu = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "?")
    mem = next((int(l.split()[1]) for l in open("/proc/meminfo") if l.startswith("MemTotal")), 0) / 1024 ** 2
    heading("Open model and local execution environment")
    say(f"LLM:      Qwen3-1.7B, Q8_0 GGUF, open weights (Apache-2.0): {cfg['model_path']}")
    say("          https://huggingface.co/Qwen/Qwen3-1.7B-GGUF")
    say(f"Runtime:  llama-cpp-python {version('llama_cpp_python')}, CPU only ({cfg['n_threads']} threads), no GPU, "
        f"no network service")
    say(f"Machine:  {cpu}, {os.cpu_count()} logical CPUs, {mem:.0f} GiB RAM")
    say(f"OS:       {platform.system()} {platform.release()}, Python {platform.python_version()}")
    say(f"Date:     {datetime.now().astimezone():%Y-%m-%d %H:%M %Z}")


def show_event(d: dict, t0: datetime | None) -> None:
    e = TraceEvent(**{f.name: d[f.name] for f in fields(TraceEvent) if f.name in d})
    at = ""
    if t0 is not None:
        secs = (datetime.fromisoformat(e.started_at) - t0).total_seconds()
        at = f"[+{int(secs) // 60:02d}:{int(secs) % 60:02d}] "
    print(flush=True)
    say(at + _line(e).strip(), BOLD + STATUS.get(e.status, ""))
    if e.kind == "model" and e.result:
        try:
            reply = json.loads(e.result)
        except (TypeError, json.JSONDecodeError):
            reply = None
        if isinstance(reply, dict):
            say(f"reasoning: {str(reply.get('reasoning', ''))[:300]}", DIM, "      ")
            args = reply.get("args")
            if reply.get("action") == "answer" and isinstance(args, dict):
                a = args.get("assessment") or {}
                say(f"answer draft: decision {a.get('decision')}, suspected class {a.get('suspected_class')}",
                    "", "      ")
            else:
                say(f"action: {reply.get('action')}  args: {json.dumps(args)[:200]}", "", "      ")
    if e.sent_to_model:
        lines = _readable(e.sent_to_model).splitlines()
        say("sent to the model:", DIM, "      ")
        for line in lines[:EVIDENCE_LINES]:
            say(line, "", "        ")
        if len(lines) > EVIDENCE_LINES:
            say(f"... {len(lines) - EVIDENCE_LINES} more lines (all of it is in the trace)", DIM, "        ")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("question")
    p.add_argument("--console", type=Path, required=True, help="the run's console output (tee)")
    p.add_argument("--out", type=Path, required=True, help="folder for the viewer-done marker; stop file to exit")
    p.add_argument("--report-delay", type=float, default=0.25, help="seconds per report line")
    a = p.parse_args()
    environment()
    heading("Held-out evaluation case: the investigation request")
    say(a.question, BOLD)
    say(f'./run.sh investigate --category full_investigation --hw-mon "{a.question}"', DIM)
    time.sleep(8)

    heading("System start (console output)")
    session, investigations, finished = None, ROOT / "runs" / "investigations", []
    console = follow(a.console, lambda: bool(finished))
    for line in console:
        if line.startswith("[sudo]"):
            continue
        say(line)
        if line.startswith("trace file:"):
            session = Path(line.split(":", 1)[1].strip())
        if line.startswith("investigations:"):
            investigations = Path(line.split(":", 1)[1].split("INV-")[0].strip())
            break

    heading("Investigation, live from the trace (one line per model or tool call)")
    done = lambda: any(l.startswith("investigation: INV-") for l in a.console.read_text().splitlines())
    t0 = None
    for raw in follow(session, done):
        d = json.loads(raw)
        kind = d.get("type")
        if kind == "turn":
            t0 = datetime.fromisoformat(d["at"])
        elif kind == "step":
            extra = {k: v for k, v in d.items() if k not in ("type", "session_id", "turn", "name", "started_at",
                                                            "duration_ms")}
            say(f"step {d['name']}: {d['duration_ms'] / 1000:.1f} s {extra or ''}", DIM)
        elif kind == "event":
            show_event(d, t0)
        elif kind == "answer":
            print(flush=True)
            say(f"final answer recorded: status {d.get('status')}", BOLD)

    while not done():
        time.sleep(1)
    last = [l for l in a.console.read_text().splitlines() if l.startswith("investigation: INV-")][-1]
    inv = last.split()[1]
    folder = investigations / inv
    heading(f"Final report: {folder}/report.md")
    for line in (folder / "report.md").read_text().splitlines():
        say(line)
        time.sleep(a.report_delay)
    heading("Saved with it: response.json (machine-readable assessment), validation.json, trace.json, hardware/")
    (a.out / "viewer-done").touch()
    while not (a.out / "stop").exists():
        time.sleep(1)


if __name__ == "__main__":
    main()
