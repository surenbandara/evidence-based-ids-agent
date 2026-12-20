"""Chat with the system in the terminal: Qwen3 with its tools; each question is one investigation, printed with its
trace and its report, and saved under runs/investigations/<investigation ID>/.

    python -m system.chat [--config configs/system.json] [--category C] [--max-calls N] [--max-seconds S]
                          [--max-tokens N] [--n-ctx N]
    HW_MON=1 python -m system.chat      also graphs CPU, temperature, RAM and disk for each question (system.hwmon)

The flags override the config's limits per question; --category fixes the query category for every question. Each question is answered on its own: the model does not see
earlier questions, so a follow-up must name its flow again. /exit quits. Piped input works too:
    echo "Find all rejected connections." | python -m system.chat
The trace starts with a session record of everything the run used; ./run.sh replay <trace> repeats it.
"""
import argparse
import dataclasses
import sys

from system.agent import Agent, Limits
from system.categories import CATEGORY_NAMES
from system.config import ROOT, load_config
from system.flowdb import read_meta
from system.hwmon import monitor_from_env
from system.manifest import build_manifest
from system.tools import DIAGNOSTICS, Tools
from system.trace import Tracer, format_trace

_NEEDS = {"db_path": "./generate_dataset.sh", "benign_reference_path": "./train_model.sh",
          "detector_dir": "./train_model.sh", "knowledge_path": "the repository (knowledge/)",
          "prompt_path": "the repository", "model_path": "./setup.sh"}


def _missing(cfg, check_model: bool) -> str | None:
    for key, script in _NEEDS.items():
        if key == "model_path" and not check_model:
            continue
        path = getattr(cfg, key)
        if not (path / "model.json" if key == "detector_dir" else path).is_file():
            return f"missing {key}: {getattr(cfg, key)} (create it with {script})"
    return None


def _report_preparation(prepared: dict | None) -> None:
    """How the model was made ready for the question, which the events do not show: the system prompt read now (the
    warm-up, on the first question) or kept in the cache from an earlier question."""
    if not prepared:
        return
    took = f"{prepared['ms'] / 1000:.2f} s" if prepared["ms"] >= 1000 else f"{prepared['ms']:.1f} ms"
    text = {"evaluated": f"read for this question in {took}", "cached": f"kept from an earlier question ({took})",
            "reset": f"read with the question (no chat template; {took})"}
    print(f"system prompt: {text.get(prepared['system_prompt'], prepared['system_prompt'])}")


def _report_hardware(monitor) -> None:
    """Wait for this question's hardware graphs (about half a second after the answer) and say where they are."""
    done = monitor.wait()
    if done is None:
        print("hardware: no graphs for this question (see hwmon.log in its run folder)")
        return
    run_dir, summary = done
    parts = [summary.get("note") or f"{len(summary['images'])} graphs"]
    conditions = summary.get("conditions") or {}
    start = (conditions.get("start") or {}).get("power_source")
    end = (conditions.get("end") or {}).get("power_source")
    if start != end:
        parts.append(f"power source changed: {start} -> {end}")
    carbon = summary.get("energy") or {}
    energy = summary.get("battery_energy")
    if energy:
        parts.append(f"on battery: {energy['total_j']:g} J")
    elif start == "mains":
        parts.append("on mains: no battery reading" if "total_j" in carbon else "on mains: no energy reading")
    if "total_j" in carbon:
        how = "CPU measured" if carbon["cpu"].startswith("measured") else "CPU estimated"
        parts.append(f"CodeCarbon {carbon['total_j']:g} J, {carbon['co2_g'] * 1000:.1f} mg CO2 ({how})")
    elif "error" in carbon:
        parts.append(carbon["error"])
    print(f"hardware: {run_dir} ({'; '.join(parts)})")


def add_flags(p: argparse.ArgumentParser) -> None:
    """The flags chat and investigate share: the config, a fixed category and the limits."""
    p.add_argument("--config", default=str(ROOT / "configs" / "system.json"))
    p.add_argument("--category", choices=CATEGORY_NAMES,
                   help="fix the query category instead of letting the model name it")
    p.add_argument("--max-calls", type=int, dest="max_model_calls", help="model calls per question")
    p.add_argument("--max-seconds", type=float, dest="max_seconds", help="seconds per question")
    p.add_argument("--max-tokens", type=int, dest="max_tokens", help="tokens per model reply")
    p.add_argument("--n-ctx", type=int, dest="n_ctx", help="the model's context window, in tokens")
    p.add_argument("--compact-at", type=float, dest="compact_at",
                   help="compact the conversation once the context is fuller than this share (0-1)")


def open_system(a: argparse.Namespace, model=None):
    """Load everything a question needs and say what was loaded; (agent, tracer, monitor), or None if something is
    missing."""
    overrides = {key: getattr(a, key) for key in ("max_model_calls", "max_seconds", "max_tokens", "n_ctx", "compact_at")
                 if getattr(a, key) is not None}
    cfg = dataclasses.replace(load_config(a.config), **overrides)
    problem = _missing(cfg, check_model=model is None)
    if problem:
        print(problem)
        return None
    meta = read_meta(cfg.db_path)
    print(f"flow database: {cfg.db_path} ({meta['n_flows']} {meta['pool']} flows)")
    if model is None:
        from system.llm import LlamaChatModel
        print(f"loading {cfg.model_path.name} ...")
        model = LlamaChatModel.from_config(cfg)
    diagnostic = getattr(a, "diagnostic", None)
    tools = Tools.from_config(cfg).with_diagnostic(diagnostic)
    if diagnostic:
        print(f"DIAGNOSTIC RUN: {DIAGNOSTICS[diagnostic]}")
    print(f"detector: model_id {tools.detector.model_id[:12]}... ({cfg.detector_dir})")
    print(f"knowledge: {len(tools.knowledge.passages)} passages ({cfg.knowledge_path})")
    print(f"limits per question: {cfg.max_model_calls} model calls, {cfg.max_seconds:g} s, {cfg.max_tokens} tokens "
          f"per reply, context {cfg.n_ctx} tokens")
    print("compaction: " + (f"at {cfg.compact_at:.0%} of the context" if cfg.compact_at else "off"))
    monitor = monitor_from_env(cfg.trace_dir)
    tracer = Tracer(cfg.trace_dir, monitor=monitor, investigations_dir=cfg.investigations_dir)
    prompt = cfg.prompt_path.read_text()
    tracer.write_session(build_manifest(cfg, tools.detector.model_id, prompt))
    agent = Agent(model, tracer, tools, system_prompt=prompt, limits=Limits.from_config(cfg),
                  default_limit=cfg.default_limit, reply_format=cfg.reply_format, guide_first=cfg.guide_first,
                  compact_at=cfg.compact_at,
                  diagnostic=DIAGNOSTICS[diagnostic] if diagnostic else None)
    print(f"trace file: {tracer.path}")
    print(f"investigations: {cfg.investigations_dir}/INV-{tracer.session_id}-NNN/ (one folder per question"
          + (", with its hardware graphs)" if monitor else ")"))
    return agent, tracer, monitor


def show(turn, monitor) -> None:
    """One investigation, as printed: the answer, the trace, the report and where its files are."""
    print(f"\nagent> {turn.answer}\n")
    print(format_trace(turn.events))
    print(f"\n{turn.report}")
    _report_preparation(turn.prepared)
    print(f"investigation: {turn.investigation_id} ({turn.status})")
    if monitor:
        _report_hardware(monitor)


def main(argv: list[str] | None = None, model=None) -> int:
    p = argparse.ArgumentParser(description="Chat with the flow-investigation system.")
    add_flags(p)
    a = p.parse_args(argv)
    system = open_system(a, model)
    if system is None:
        return 1
    agent, tracer, monitor = system
    print("Ask about the flows; each question is answered on its own, without earlier questions. /exit quits.")
    interactive = sys.stdin.isatty()
    while True:
        try:
            line = input("\nyou> " if interactive else "")
        except (EOFError, KeyboardInterrupt):
            break
        line = line.strip()
        if not interactive and line:
            print(f"\nyou> {line}")
        if not line:
            continue
        if line == "/exit":
            break
        if line == "/reset":
            print("nothing to reset: each question already starts fresh")
            continue
        show(agent.ask(line, category=a.category), monitor)
    print(f"\ntrace saved to {tracer.path}")
    if monitor:
        monitor.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
