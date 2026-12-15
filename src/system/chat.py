"""Chat with the system in the terminal: Qwen3 with the query_flows tool; every answer is printed with its trace.

    python -m system.chat [--config configs/system.json]

Commands: /reset forgets earlier questions, /exit quits. Piped input works too:
    echo "Find all rejected connections." | python -m system.chat
"""
import argparse
import json
import sys

from system.agent import Agent
from system.config import ROOT, load_config
from system.flowdb import read_meta
from system.query_tool import FlowQuery
from system.trace import Tracer, format_trace

_NEEDS = {"db_path": "./generate_dataset.sh", "benign_reference_path": "./train_model.sh",
          "prompt_path": "the repository", "model_path": "./setup.sh"}


def _missing(cfg, check_model: bool) -> str | None:
    for key, script in _NEEDS.items():
        if key == "model_path" and not check_model:
            continue
        if not getattr(cfg, key).is_file():
            return f"missing {key}: {getattr(cfg, key)} (create it with {script})"
    return None


def main(argv: list[str] | None = None, model=None) -> int:
    p = argparse.ArgumentParser(description="Chat with the flow-investigation system.")
    p.add_argument("--config", default=str(ROOT / "configs" / "system.json"))
    a = p.parse_args(argv)
    cfg = load_config(a.config)
    problem = _missing(cfg, check_model=model is None)
    if problem:
        print(problem)
        return 1
    meta = read_meta(cfg.db_path)
    print(f"flow database: {cfg.db_path} ({meta['n_flows']} {meta['pool']} flows)")
    if model is None:
        from system.llm import LlamaChatModel
        print(f"loading {cfg.model_path.name} ...")
        model = LlamaChatModel(cfg.model_path, cfg.n_ctx, cfg.n_threads, cfg.seed, cfg.sampling, cfg.thinking)
    tool = FlowQuery(cfg.db_path, json.loads(cfg.benign_reference_path.read_text()), cfg.query_seconds)
    tracer = Tracer(cfg.trace_dir)
    agent = Agent(model, tool, tracer, system_prompt=cfg.prompt_path.read_text(),
                  max_model_calls=cfg.max_model_calls, max_tokens=cfg.max_tokens, default_limit=cfg.default_limit)
    print(f"trace file: {tracer.path}")
    print("Ask about the flows. /reset forgets earlier questions, /exit quits.")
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
            agent.reset()
            print("history cleared")
            continue
        turn = agent.ask(line)
        print(f"\nagent> {turn.answer}\n")
        print(format_trace(turn.events))
    print(f"\ntrace saved to {tracer.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
