import json
import random

import joblib
import pytest

from detector.build import fit_on_training, run_build
from detector.cases import predict_cases
from detector.config import CASE_FORBIDDEN, MODEL_FORBIDDEN
from detector.io import file_sha256, read_jsonl
from detector.load import load_connections
from detector.split import assign_splits
from tests.detector.conftest import make_network_db, synthetic_rows


def test_fit_on_training_ignores_val_and_test(synthetic_db):
    conn, _ = load_connections(synthetic_db)
    main = conn[conn.pool == "main"]
    split = assign_splits(main, 42)
    enc_a, ref_a = fit_on_training(main, split)
    t = split == "train"
    enc_b, ref_b = fit_on_training(main[t], split[t])
    assert enc_a.to_spec() == enc_b.to_spec() and ref_a == ref_b


def test_build_end_to_end(synthetic_db, tmp_path):
    record = run_build(synthetic_db, tmp_path / "a", tmp_path / "models", seed=42)
    det, ev, mod = tmp_path / "a" / "detector", tmp_path / "a" / "evaluator", tmp_path / "models"
    for f in ["model.joblib", "model.json", "feature_spec.json", "benign_reference.json"]:
        assert (mod / f).exists() and not (det / f).exists()
    for f in ["cases.jsonl", "predictions.jsonl"]:
        assert (det / f).exists() and not (mod / f).exists()
    for f in ["labels.jsonl", "metrics.json", "metrics.md", "data_flow.json", "run_record.json", "grid_results.json",
              "confusion_random_forest_test.png", "confusion_decision_tree_test.png"]:
        assert (ev / f).exists()
    assert not (det / "labels.jsonl").exists()
    cases = read_jsonl(det / "cases.jsonl")
    assert all(not set(c) & CASE_FORBIDDEN and not set(c["observed"]) & CASE_FORBIDDEN for c in cases)
    assert {lab["pool"] for lab in read_jsonl(ev / "labels.jsonl")} == {"test", "dev", "hard_case_ftp_6969"}
    spec = json.loads((mod / "feature_spec.json").read_text())
    assert not set(spec["feature_names"]) & MODEL_FORBIDDEN
    model = joblib.load(mod / "model.joblib")
    live = predict_cases(model, cases, spec["feature_names"], json.loads((mod / "model.json").read_text())["model_id"])
    assert live == read_jsonl(det / "predictions.jsonl")
    assert set(json.loads((ev / "metrics.json").read_text())) == {
        "random_forest/val", "random_forest/test", "random_forest/test_before_dedup", "decision_tree/val",
        "decision_tree/test"}
    assert record["dataset_sha256"] == file_sha256(synthetic_db)


def test_build_is_deterministic(synthetic_db, tmp_path):
    run_build(synthetic_db, tmp_path / "a", tmp_path / "a" / "models", seed=42)
    run_build(synthetic_db, tmp_path / "b", tmp_path / "b" / "models", seed=42)
    for rel in ["detector/cases.jsonl", "evaluator/labels.jsonl", "evaluator/metrics.json", "evaluator/data_flow.json",
                "models/model.joblib", "models/benign_reference.json"]:
        assert (tmp_path / "a" / rel).read_bytes() == (tmp_path / "b" / rel).read_bytes()


def test_build_stops_when_dedup_empties_a_split(tmp_path):
    rows = synthetic_rows(random.Random(0))
    for r in rows:
        if r["attack_type"] == "ftp" and r["dst_port"] == 21:   # every FTP connection becomes the same vector
            r.update(duration=2.0, src_bytes=100.0, dst_bytes=200.0, src_pkts=10, dst_pkts=10,
                     src_ip_bytes=600, dst_ip_bytes=640)
    db = make_network_db(tmp_path / "same_ftp.db", rows)
    with pytest.raises(ValueError, match="ftp_bruteforce"):
        run_build(db, tmp_path / "out", tmp_path / "models", seed=42)


def test_run_record_reports_single_flow_latency(synthetic_db, tmp_path):
    record = run_build(synthetic_db, tmp_path / "a", tmp_path / "models", seed=42)
    assert record["predict_seconds_single_flow"] > record["predict_seconds_per_flow"] > 0
