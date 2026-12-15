#!/usr/bin/env bash
# Preprocess the dataset, split it and train the random-forest intrusion detector.
#
#   ./train_model.sh [--seed 42] [--db dataset/Network_Dataset.db] [--out artifacts] [--models models/detector]
#
# Writes
#   models/detector/     the detector: model.joblib, model.json, feature_spec.json, benign_reference.json
#   artifacts/detector/  the evaluation flows without labels: cases.jsonl, predictions.jsonl
#   artifacts/evaluator/ labels.jsonl, metrics and confusion matrices (the running system never reads these)
# The build is deterministic for a given dataset and seed, so rerunning it reproduces the same model and flow IDs.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
[[ -x .venv/bin/python ]] || { echo "No .venv: run ./setup.sh first"; exit 1; }
export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"
exec .venv/bin/python -m detector.build --db dataset/Network_Dataset.db --out artifacts --models models/detector \
  --seed 42 "$@"
