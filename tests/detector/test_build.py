import json

import joblib

from detector.build import fit_on_training, run_build
from detector.cases import predict_cases
from detector.config import CASE_FORBIDDEN, MODEL_FORBIDDEN
from detector.io import file_sha256, read_jsonl
from detector.load import load_connections
from detector.split import assign_splits


def test_fit_on_training_ignores_val_and_test(synthetic_db):
    conn, _ = load_connections(synthetic_db)
    main = conn[conn.pool == "main"]
    split = assign_splits(main, 42)
    enc_a, ref_a = fit_on_training(main, split)
    t = split == "train"
    enc_b, ref_b = fit_on_training(main[t], split[t])
    assert enc_a.to_spec() == enc_b.to_spec() and ref_a == ref_b


def test_build_end_to_end(synthetic_db, tmp_path):
    record = run_build(synthetic_db, tmp_path / "a", seed=42)
    det, ev = tmp_path / "a" / "detector", tmp_path / "a" / "evaluator"
    for f in ["model.joblib", "model.json", "feature_spec.json", "benign_reference.json", "cases.jsonl",
              "predictions.jsonl"]:
        assert (det / f).exists()
    for f in ["labels.jsonl", "metrics.json", "metrics.md", "data_flow.json", "run_record.json", "grid_results.json",
              "confusion_random_forest_test.png", "confusion_decision_tree_test.png"]:
        assert (ev / f).exists()
    assert not (det / "labels.jsonl").exists()
    cases = read_jsonl(det / "cases.jsonl")
    assert all(not set(c) & CASE_FORBIDDEN and not set(c["observed"]) & CASE_FORBIDDEN for c in cases)
    assert {lab["pool"] for lab in read_jsonl(ev / "labels.jsonl")} == {"test", "dev", "hard_case_ftp_6969"}
    spec = json.loads((det / "feature_spec.json").read_text())
    assert not set(spec["feature_names"]) & MODEL_FORBIDDEN
    model = joblib.load(det / "model.joblib")
    live = predict_cases(model, cases, spec["feature_names"], json.loads((det / "model.json").read_text())["model_id"])
    assert live == read_jsonl(det / "predictions.jsonl")
    assert set(json.loads((ev / "metrics.json").read_text())) == {
        "random_forest/val", "random_forest/test", "random_forest/test_before_dedup", "decision_tree/val",
        "decision_tree/test"}
    assert record["dataset_sha256"] == file_sha256(synthetic_db)


def test_build_is_deterministic(synthetic_db, tmp_path):
    run_build(synthetic_db, tmp_path / "a", seed=42)
    run_build(synthetic_db, tmp_path / "b", seed=42)
    for rel in ["detector/cases.jsonl", "evaluator/labels.jsonl", "evaluator/metrics.json", "evaluator/data_flow.json"]:
        assert (tmp_path / "a" / rel).read_bytes() == (tmp_path / "b" / rel).read_bytes()
