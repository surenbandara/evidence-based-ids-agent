#!/usr/bin/env bash
# Build the running system's flow database from the evaluation data.
#
#   ./generate_dataset.sh [dev|test]      (default dev)
#
# Reads the flows in artifacts/detector/cases.jsonl and only the pool field of artifacts/evaluator/labels.jsonl,
# and writes system_db/flows.sqlite with no labels. This database is what the system's query tool reads.
# Use dev while building and testing the system; build test only for the final evaluation.
# Checking answers against the true classes is a separate step that looks flow IDs up in labels.jsonl.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
[[ -x .venv/bin/python ]] || { echo "No .venv: run ./setup.sh first"; exit 1; }
export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"
exec .venv/bin/python -m evaluation.export_flows --pool "${1:-dev}" --out system_db/flows.sqlite
