#!/usr/bin/env bash
# Download the Netslab 5G ORAN IDD dataset from Kaggle into ./dataset.
#
# The ~25 GB archive is streamed to disk (dataset/archive.zip.part) and resumes
# if interrupted: just run this script again. Once complete and checksum-verified
# it is extracted into ./dataset. Rerunning is safe; finished steps are skipped.
#
# By default the 47 GB "Attack (Legacy) Version 1" folder is not extracted, because
# all 146 GB extracted plus the archive would not fit on disk. archive.zip is kept,
# so it can be extracted later. Passing any --exclude replaces that default, e.g.:
#   bash download_dataset.sh --exclude "Attack (Legacy) Version 1" --exclude DoS
#
# Needs Kaggle credentials in ~/.kaggle (kaggle.json or access_token).

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATASET_DIR="$PROJECT_DIR/dataset"
DATASET_NAME="netslabdemo/netslab-5g-oran-idd"
VENV_DIR="$PROJECT_DIR/.venv"
# src/download_dataset.py relies on internals of this exact version.
KAGGLE_VERSION="1.7.4.5"

if [ "$#" -eq 0 ]; then
    set -- --exclude "Attack (Legacy) Version 1"
fi

mkdir -p "$DATASET_DIR"

if [ ! -d "$VENV_DIR" ]; then
    echo "Creating virtual environment..."
    python3 -m venv "$VENV_DIR"
fi
source "$VENV_DIR/bin/activate"

if [ "$(python -c 'import importlib.metadata as m; print(m.version("kaggle"))' 2>/dev/null)" != "$KAGGLE_VERSION" ]; then
    echo "Installing kaggle $KAGGLE_VERSION..."
    python -m pip install "kaggle==$KAGGLE_VERSION"
fi

exec python "$PROJECT_DIR/src/download_dataset.py" "$DATASET_NAME" "$DATASET_DIR" "$@"
