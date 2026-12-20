"""Build the running system's flow database from one pool of the evaluation data (dev or test).

    python -m evaluation.export_flows --pool dev [--cases artifacts/detector/cases.jsonl]
        [--labels artifacts/evaluator/labels.jsonl] [--out system_db/flows.sqlite]

Only the pool field of the labels file is read, to choose which flows go in; no label reaches the database.
Checking the system's answers against the true classes is a separate step that looks flow IDs up in labels.jsonl.
"""
import argparse
import json
from pathlib import Path

from system.flowdb import build_flow_db

POOLS = ("dev", "test", "hard_case_ftp_6969", "eval")
# eval: the final evaluation's database, the test pool and the port-6969 hard cases together (one evaluation case,
# slot 20 in docs/final-report/evaluation-cases.md, comes from the hard cases)
_MEMBERS = {"eval": ("test", "hard_case_ftp_6969")}


def pool_ids(labels_path: Path, pool: str) -> list[str]:
    if pool not in POOLS:
        raise ValueError(f"pool must be one of {POOLS}, got {pool!r}")
    members = _MEMBERS.get(pool, (pool,))
    ids = []
    with Path(labels_path).open() as fh:
        for line in fh:
            row = json.loads(line)
            if row["pool"] in members:
                ids.append(row["case_id"])
    return ids


def export_pool(pool: str, cases_path: Path, labels_path: Path, out_path: Path) -> int:
    return build_flow_db(cases_path, pool_ids(labels_path, pool), out_path, {"pool": pool})


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Build the system's label-free flow database from one pool.")
    p.add_argument("--pool", default="dev", choices=POOLS)
    p.add_argument("--cases", type=Path, default=Path("artifacts/detector/cases.jsonl"))
    p.add_argument("--labels", type=Path, default=Path("artifacts/evaluator/labels.jsonl"))
    p.add_argument("--out", type=Path, default=Path("system_db/flows.sqlite"))
    a = p.parse_args(argv)
    n = export_pool(a.pool, a.cases, a.labels, a.out)
    print(f"{n} {a.pool} flows -> {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
