#!/usr/bin/env bash
# Set up what the system needs: the Python environment, an LLM (GGUF) and the dataset.
#
#   ./setup.sh [model]       model = a name from models.json (default qwen3-1.7b)
#   ./setup.sh --list        show the model names
#
# Anything already present is kept: the venv is reused, a model already in models/<name>/ is not downloaded again,
# and the dataset download is skipped when dataset/Network_Dataset.db is there. The dataset file is checked against
# the SHA-256 recorded in docs/detector-results.md. Downloading it needs Kaggle credentials in ~/.kaggle.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

KAGGLE_DATASET="netslabdemo/netslab-5g-oran-idd"
KAGGLE_VERSION="1.7.4.5"
DATASET_FILE="Network_Dataset.db"
DATASET_SHA256="0983276132a7f0a6271a299b616542e138f1568c1ce0a2d98b3717532e0c9864"

if [[ "${1:-}" == "--list" ]]; then
  python3 -c 'import json; print("\n".join(json.load(open("models.json"))))'
  exit 0
fi
MODEL="${1:-qwen3-1.7b}"

echo "== Python environment (.venv)"
[[ -x .venv/bin/python ]] || "${PYTHON:-python3}" -m venv .venv
source .venv/bin/activate
if [[ ! -f .venv/.requirements-installed ]] || ! cmp -s requirements.txt .venv/.requirements-installed; then
  python -m pip install --upgrade pip
  CMAKE_ARGS="${CMAKE_ARGS:--DGGML_NATIVE=ON}" python -m pip install -r requirements.txt
  cp requirements.txt .venv/.requirements-installed
else
  echo "requirements already installed"
fi

echo "== Model: $MODEL"
SPEC=$(python -c 'import json, sys
m = json.load(open("models.json"))
if sys.argv[1] not in m:
    sys.exit(f"unknown model {sys.argv[1]!r}; choose one of: {chr(32).join(m)}")
print(m[sys.argv[1]]["repo"], m[sys.argv[1]]["pattern"])' "$MODEL")
read -r REPO PATTERN <<< "$SPEC"
# The model files present. Bash keeps a pattern without wildcards (an exact file name) even when no such file exists,
# so every match is checked.
find_model() {
  FOUND=()
  local f
  for f in models/"$MODEL"/$PATTERN; do
    if [[ -f "$f" ]]; then FOUND+=("$f"); fi
  done
}
shopt -s nullglob nocaseglob
find_model
if (( ${#FOUND[@]} == 0 )); then
  hf download "$REPO" --include "$PATTERN" --local-dir "models/$MODEL"
  find_model
fi
shopt -u nullglob nocaseglob
if (( ${#FOUND[@]} != 1 )); then
  echo "expected one file matching $PATTERN in models/$MODEL, found ${#FOUND[@]}; keep only the one you want"
  exit 1
fi
echo "model file: ${FOUND[0]}"

echo "== Dataset: dataset/$DATASET_FILE"
mkdir -p dataset
if [[ ! -f "dataset/$DATASET_FILE" ]]; then
  if [[ "$(python -c 'import importlib.metadata as m; print(m.version("kaggle"))' 2>/dev/null)" != "$KAGGLE_VERSION" ]]; then
    python -m pip install "kaggle==$KAGGLE_VERSION"
  fi
  kaggle datasets download -d "$KAGGLE_DATASET" -f "$DATASET_FILE" -p dataset
  if [[ -f "dataset/$DATASET_FILE.zip" ]]; then
    python -m zipfile -e "dataset/$DATASET_FILE.zip" dataset && rm "dataset/$DATASET_FILE.zip"
  fi
else
  echo "already present, not downloading"
fi
echo "$DATASET_SHA256  dataset/$DATASET_FILE" | sha256sum -c -

echo
echo "Setup done. Next: ./train_model.sh, then ./generate_dataset.sh, then ./run.sh chat"
