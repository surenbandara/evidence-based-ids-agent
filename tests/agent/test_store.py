import json
import shutil

import pytest

from agent.store import DetectorStore


def test_store_loads_synthetic_artifacts(artifacts, store):
    model_json = json.loads((artifacts / "detector" / "model.json").read_text())
    assert store.model_id == model_json["model_id"]
    assert store.classes == model_json["classes"]
    assert len(store.feature_names) > 50 and store.case_ids
    assert store.has_case(store.case_ids[0]) and not store.has_case("case-999999")
    row = store.features(store.case_ids[0])
    assert list(row.columns) == store.feature_names and len(row) == 1
    assert set(store.reference) >= {"numeric", "categorical", "n_connections"}


def test_store_refuses_evaluator_dir(artifacts):
    with pytest.raises(ValueError, match="evaluator"):
        DetectorStore(artifacts / "evaluator")


def test_store_refuses_tampered_model(artifacts, tmp_path):
    copy = tmp_path / "detector"
    shutil.copytree(artifacts / "detector", copy)
    meta = json.loads((copy / "model.json").read_text())
    meta["model_id"] = "0" * 64
    (copy / "model.json").write_text(json.dumps(meta))
    with pytest.raises(ValueError, match="model"):
        DetectorStore(copy)
