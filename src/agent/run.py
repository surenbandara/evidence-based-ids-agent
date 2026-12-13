"""Batch runner: investigate a list of cases with one configuration, measuring energy and peak memory (spec 7).

    python -m agent.run --config configs/efficient.json --cases eval/case_ids.txt [--out runs] [--run-id ID] [--no-energy]

Energy comes from CodeCarbon, one task per case. It reads Intel RAPL when /sys/class/powercap is readable
("rapl"), and otherwise falls back to its own estimate ("estimate"); run_summary.json records which.
One case that crashes is recorded as harness_error and the batch carries on.
"""
import argparse
import importlib.metadata
import os
import re
import resource
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import agent.investigate as inv
from agent.config import CASE_ID_PATTERN, FORBIDDEN_PATH_PART, load_config
from agent.tools import Toolbox
from detector.io import write_json

RAPL_PATH = "/sys/class/powercap/intel-rapl/intel-rapl:0/energy_uj"
_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def energy_mode(path: str = RAPL_PATH) -> str:
    return "rapl" if os.access(path, os.R_OK) else "estimate"


def make_tracker(run_dir: Path, run_id: str):
    from codecarbon import OfflineEmissionsTracker
    return OfflineEmissionsTracker(country_iso_code="IRL", output_dir=str(run_dir), project_name=run_id,
                                   log_level="error")


def read_case_ids(path: Path) -> list[str]:
    """One case ID per line; blank lines and surrounding spaces are ignored, anything else stops the run."""
    ids: list[str] = []
    for n, line in enumerate(Path(path).read_text().splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        if not re.match(CASE_ID_PATTERN, line):
            raise SystemExit(f"{path}: line {n}: not a case ID: {line!r}")
        if line in ids:
            raise SystemExit(f"{path}: line {n}: {line} is listed twice")
        ids.append(line)
    return ids


def _peak_rss_mb() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024  # Linux reports KiB


def run_cases(config, case_ids: list[str], out_dir: Path, run_id: str, model, toolbox, tracker=None) -> dict:
    run_dir = Path(out_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    investigations = []
    if tracker is not None:
        tracker.start()
    try:
        for case_id in case_ids:
            entry = {"investigation_id": f"{run_id}-{case_id}", "case_id": case_id, "status": "harness_error",
                     "decision": None, "seconds": None, "prompt_tokens": None, "completion_tokens": None,
                     "model_calls": None, "tool_calls": None, "energy_kwh": None, "error": None}
            if tracker is not None:
                tracker.start_task(case_id)
            start = time.perf_counter()
            try:
                (a,) = inv.investigate_cases(config, [case_id], out_dir, run_id, model, toolbox)
                used = a["budgets_used"]
                entry.update(investigation_id=a["investigation_id"], status=a["status"], decision=a["decision"],
                             **{k: used[k] for k in ("prompt_tokens", "completion_tokens", "model_calls",
                                                     "tool_calls")})
            except Exception as exc:  # one broken case must not end an overnight batch
                entry["error"] = f"{type(exc).__name__}: {exc}"
            finally:
                entry["seconds"] = time.perf_counter() - start
                if tracker is not None:
                    data = tracker.stop_task()
                    entry["energy_kwh"] = None if data is None else float(data.energy_consumed)
            investigations.append(entry)
    finally:
        if tracker is not None:
            tracker.stop()

    energies = [i["energy_kwh"] for i in investigations if i["energy_kwh"] is not None]
    summary = {"run_id": run_id, "config_name": config.name, "n_cases": len(case_ids),
               "peak_rss_mb": _peak_rss_mb(),
               "energy_mode": energy_mode() if tracker is not None else None,
               "energy_kwh_total": sum(energies) if energies else None,
               "codecarbon_version": importlib.metadata.version("codecarbon"),
               "investigations": investigations}
    write_json(run_dir / "run_summary.json", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent.run", description=__doc__.splitlines()[0])
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--cases", required=True, type=Path, help="text file, one case ID per line")
    parser.add_argument("--out", default=Path("runs"), type=Path)
    parser.add_argument("--run-id")
    parser.add_argument("--no-energy", action="store_true", help="skip CodeCarbon")
    args = parser.parse_args(argv)
    if args.run_id is not None and not _RUN_ID.match(args.run_id):
        parser.error("--run-id may use letters, digits, '.', '_' and '-' only")
    if FORBIDDEN_PATH_PART in args.out.parts:
        parser.error(f"--out may not point into an '{FORBIDDEN_PATH_PART}' folder")

    case_ids = read_case_ids(args.cases)
    config = load_config(args.config)
    toolbox = Toolbox.from_config(config)
    unknown = [c for c in case_ids if not toolbox.store.has_case(c)]
    if unknown:
        parser.error(f"unknown case: {', '.join(unknown)}")
    run_id = args.run_id or f"{config.name}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    run_dir = args.out / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    model = inv.load_model(config)
    tracker = None if args.no_energy else make_tracker(run_dir, run_id)
    s = run_cases(config, case_ids, args.out, run_id, model, toolbox, tracker)

    counts: dict[str, int] = {}
    for i in s["investigations"]:
        counts[i["status"]] = counts.get(i["status"], 0) + 1
    energy = "not measured" if s["energy_kwh_total"] is None else f"{s['energy_kwh_total']:.6f} kWh ({s['energy_mode']})"
    print(f"{s['n_cases']} cases: " + ", ".join(f"{n} {k}" for k, n in sorted(counts.items())))
    print(f"energy {energy}; peak memory {s['peak_rss_mb']:.0f} MB")
    print(f"summary: {run_dir / 'run_summary.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
