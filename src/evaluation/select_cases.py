"""Pick the evaluation cases once, with a fixed seed, and freeze them in eval/ (spec 9.1).

    python -m evaluation.select_cases --labels artifacts/evaluator/labels.jsonl \
        --predictions artifacts/detector/predictions.jsonl --out eval [--dev] [--seed 42]

Main set: 6 random test cases per class, plus the 4 remaining test cases with the smallest detector margin (picked by
detector output, not by label). Hard set: 4 random cases from the hard_case_ftp_6969 pool. --dev picks development
cases the same way from the dev pool (2 per class plus 2 low-margin), for prompt work and the dev trial.
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np

from detector.config import CLASSES
from detector.io import read_jsonl, write_json

HARD_POOL = "hard_case_ftp_6969"


def margin(prediction: dict) -> float:
    """Top score minus runner-up score: the same margin run_detector reports."""
    top, second = sorted(prediction["class_scores"].values(), reverse=True)[:2]
    return top - second


def _pick(labels, predictions, pool, per_class, n_low, rng, exclude=()) -> list[dict]:
    by_id = {p["case_id"]: p for p in predictions}
    in_pool = [lab for lab in labels if lab["pool"] == pool and lab["case_id"] not in set(exclude)]
    chosen = []
    for cls in CLASSES:
        ids = sorted(lab["case_id"] for lab in in_pool if lab["true_class"] == cls)
        if len(ids) < per_class:
            raise ValueError(f"class {cls} has {len(ids)} {pool} cases; {per_class} are needed")
        chosen += [{"case_id": ids[i], "reason": f"stratified:{cls}"}
                   for i in sorted(rng.choice(len(ids), per_class, replace=False))]
    taken = {c["case_id"] for c in chosen}
    rest = sorted((lab["case_id"] for lab in in_pool if lab["case_id"] not in taken),
                  key=lambda cid: (margin(by_id[cid]), cid))
    return chosen + [{"case_id": cid, "reason": "low_margin"} for cid in rest[:n_low]]


def select_cases(labels: list[dict], predictions: list[dict], seed: int) -> dict:
    rng = np.random.default_rng(seed)
    main = _pick(labels, predictions, "test", 6, 4, rng)
    hard_ids = sorted(lab["case_id"] for lab in labels if lab["pool"] == HARD_POOL)
    if len(hard_ids) < 4:
        raise ValueError(f"the {HARD_POOL} pool has {len(hard_ids)} cases; 4 are needed")
    hard = [{"case_id": hard_ids[i], "reason": "hard"} for i in sorted(rng.choice(len(hard_ids), 4, replace=False))]
    return {"seed": seed, "main": main, "hard": hard}


def select_dev_cases(labels: list[dict], predictions: list[dict], seed: int, per_class: int = 2, low_margin: int = 2,
                     exclude=()) -> dict:
    rng = np.random.default_rng(seed)
    return {"seed": seed, "main": _pick(labels, predictions, "dev", per_class, low_margin, rng, exclude)}


def _freeze(path: Path, obj) -> None:
    """Write once: the same content again is fine, a different selection is refused."""
    if path.exists() and json.loads(path.read_text()) != obj:
        raise SystemExit(f"{path} exists with a different selection; the selection is frozen. "
                         "Delete it by hand only if you mean to re-select.")
    write_json(path, obj)


def _ids_file(path: Path, ids: list[str]) -> None:
    path.write_text("".join(f"{cid}\n" for cid in sorted(ids)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evaluation.select_cases", description=__doc__.splitlines()[0])
    parser.add_argument("--labels", required=True, type=Path)
    parser.add_argument("--predictions", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--dev", action="store_true", help="pick development cases instead")
    args = parser.parse_args(argv)
    labels, predictions = read_jsonl(args.labels), read_jsonl(args.predictions)
    args.out.mkdir(parents=True, exist_ok=True)
    if args.dev:
        sel = select_dev_cases(labels, predictions, args.seed)
        _freeze(args.out / "dev_cases.json", sel)
        _ids_file(args.out / "dev_case_ids.txt", [c["case_id"] for c in sel["main"]])
        print(f"{len(sel['main'])} dev cases -> {args.out / 'dev_case_ids.txt'}")
        return 0
    sel = select_cases(labels, predictions, args.seed)
    _freeze(args.out / "cases.json", sel)
    main_ids = [c["case_id"] for c in sel["main"]]
    _ids_file(args.out / "case_ids.txt", main_ids + [c["case_id"] for c in sel["hard"]])
    _ids_file(args.out / "case_ids_main.txt", main_ids)
    by_id = {p["case_id"]: p for p in predictions}
    lows = ", ".join(f"{c['case_id']} {margin(by_id[c['case_id']]):.3f}" for c in sel["main"]
                     if c["reason"] == "low_margin")
    print(f"{len(main_ids)} main + {len(sel['hard'])} hard cases -> {args.out / 'case_ids.txt'}")
    print(f"low-margin picks: {lows}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
