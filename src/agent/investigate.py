"""Investigate one or more cases and write the run folder (spec 6.6, 7).

    python -m agent.investigate --case case-000123 --config configs/efficient.json [--out runs] [--run-id ID]

The run folder holds config.json (the configuration, model hash and library versions), traces.jsonl, and one
assessment JSON and one Markdown report per investigation.
"""
import argparse
import dataclasses
import importlib.metadata
import platform
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from agent.config import CASE_ID_PATTERN, FORBIDDEN_PATH_PART, load_config
from agent.harness import investigate
from agent.knowledge import load_passages
from agent.report import render_report
from agent.tools import Toolbox
from agent.trace import TraceWriter
from detector.io import file_sha256, write_json

_PACKAGES = {"llama_cpp": "llama_cpp_python", "numpy": "numpy", "scikit-learn": "scikit-learn", "shap": "shap",
             "codecarbon": "codecarbon"}
_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def load_model(config):
    """The real model; a module-level function so tests can replace it."""
    from agent.llm import LlamaChatModel
    return LlamaChatModel.from_config(config)


def _jsonable(value):
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def _version(dist: str) -> str:
    try:
        return importlib.metadata.version(dist)
    except importlib.metadata.PackageNotFoundError:
        return "not installed"


def config_record(config) -> dict:
    model = Path(config.model_path)
    return {"config": _jsonable(dataclasses.asdict(config)),
            "model_sha256": file_sha256(model) if model.is_file() else None,
            "versions": {"python": platform.python_version(),
                         **{name: _version(dist) for name, dist in _PACKAGES.items()}},
            "n_threads": config.n_threads, "seed": config.seed}


def investigate_cases(config, case_ids: list[str], out_dir: Path, run_id: str, model, toolbox) -> list[dict]:
    """Investigate each case into out_dir/run_id; safe to call again on the same folder (it appends)."""
    run = Path(out_dir) / run_id
    (run / "assessments").mkdir(parents=True, exist_ok=True)
    (run / "reports").mkdir(exist_ok=True)
    if not (run / "config.json").exists():
        write_json(run / "config.json", config_record(config))
    trace_path = run / "traces.jsonl"
    trace = TraceWriter(trace_path, run_id)
    passages = {p["passage_id"]: p for p in load_passages(config.knowledge_path)}
    results = []
    for case_id in case_ids:
        r = investigate(case_id, config, model, toolbox, trace, run_id)
        iid = r.assessment["investigation_id"]
        write_json(run / "assessments" / f"{iid}.json", r.assessment)
        (run / "reports" / f"{iid}.md").write_text(render_report(r.assessment, r.evidence, passages, str(trace_path)))
        results.append(r.assessment)
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent.investigate", description=__doc__.splitlines()[0])
    parser.add_argument("--case", action="append", required=True, help="case ID, e.g. case-000123 (repeatable)")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--out", default=Path("runs"), type=Path)
    parser.add_argument("--run-id")
    args = parser.parse_args(argv)
    bad = [c for c in args.case if not re.match(CASE_ID_PATTERN, c)]
    if bad:
        parser.error(f"not a case ID: {', '.join(bad)}")
    if args.run_id is not None and not _RUN_ID.match(args.run_id):
        parser.error("--run-id may use letters, digits, '.', '_' and '-' only")
    if FORBIDDEN_PATH_PART in args.out.parts:
        parser.error(f"--out may not point into an '{FORBIDDEN_PATH_PART}' folder")

    config = load_config(args.config)
    toolbox = Toolbox.from_config(config)
    unknown = [c for c in args.case if not toolbox.store.has_case(c)]
    if unknown:
        parser.error(f"unknown case: {', '.join(unknown)}")
    run_id = args.run_id or f"{config.name}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    model = load_model(config)
    for a in investigate_cases(config, args.case, args.out, run_id, model, toolbox):
        report = args.out / run_id / "reports" / f"{a['investigation_id']}.md"
        print(f"{a['case_id']}: {a['decision']} (certainty {a['certainty']}, {a['status']}) -> {report}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
