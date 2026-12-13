import json

import pytest

from detector.config import CLASSES
from evaluation.select_cases import main, margin, select_cases, select_dev_cases
from tests.evaluation.conftest import labels_and_preds


def test_select_cases_counts_and_reasons():
    labels, preds = labels_and_preds()
    sel = select_cases(labels, preds, seed=42)
    assert sel["seed"] == 42 and len(sel["main"]) == 28 and len(sel["hard"]) == 4
    reasons = [c["reason"] for c in sel["main"]]
    assert reasons.count("low_margin") == 4
    assert all(reasons.count(f"stratified:{cls}") == 6 for cls in CLASSES)
    pool = {lab["case_id"]: lab for lab in labels}
    assert all(pool[c["case_id"]]["pool"] == "test" for c in sel["main"])
    assert all(pool[c["case_id"]]["pool"] == "hard_case_ftp_6969" and c["reason"] == "hard" for c in sel["hard"])
    stratified = {c["case_id"] for c in sel["main"] if c["reason"].startswith("stratified")}
    by_id = {p["case_id"]: p for p in preds}
    rest = sorted((lab["case_id"] for lab in labels if lab["pool"] == "test" and lab["case_id"] not in stratified),
                  key=lambda c: (margin(by_id[c]), c))
    assert {c["case_id"] for c in sel["main"] if c["reason"] == "low_margin"} == set(rest[:4])
    assert len({c["case_id"] for c in sel["main"] + sel["hard"]}) == 32
    assert select_cases(labels, preds, seed=42) == sel
    assert select_cases(labels, preds, seed=7) != sel


def test_low_margin_uses_detector_margin_only():
    labels, preds = labels_and_preds()
    sel = select_cases(labels, preds, seed=42)
    low = [c["case_id"] for c in sel["main"] if c["reason"] == "low_margin"]
    by_id = {p["case_id"]: p for p in preds}
    assert max(margin(by_id[c]) for c in low) <= min(
        margin(by_id[lab["case_id"]]) for lab in labels
        if lab["pool"] == "test" and lab["case_id"] not in {c["case_id"] for c in sel["main"]})


def test_margin():
    assert margin({"class_scores": {"a": 0.7, "b": 0.2, "c": 0.1}}) == pytest.approx(0.5)


def test_select_cases_too_few():
    labels, preds = labels_and_preds(short="port_scan")
    with pytest.raises(ValueError, match="port_scan"):
        select_cases(labels, preds, seed=42)


def test_select_dev_cases():
    labels, preds = labels_and_preds()
    dev = select_dev_cases(labels, preds, seed=42)
    assert set(dev) == {"seed", "main"} and len(dev["main"]) == 10
    assert all(lab["pool"] == "dev" for lab in labels if lab["case_id"] in {c["case_id"] for c in dev["main"]})
    first = dev["main"][0]["case_id"]
    again = select_dev_cases(labels, preds, seed=42, exclude=(first,))
    assert first not in {c["case_id"] for c in again["main"]}


def _write_inputs(tmp_path):
    labels, preds = labels_and_preds()
    lp, pp = tmp_path / "labels.jsonl", tmp_path / "preds.jsonl"
    lp.write_text("".join(json.dumps(x) + "\n" for x in labels))
    pp.write_text("".join(json.dumps(x) + "\n" for x in preds))
    return ["--labels", str(lp), "--predictions", str(pp), "--out", str(tmp_path / "eval")]


def test_cli_writes_frozen_files(tmp_path):
    args = _write_inputs(tmp_path)
    assert main(args) == 0
    out = tmp_path / "eval"
    ids = (out / "case_ids.txt").read_text().split()
    assert len(ids) == 32 and ids == sorted(ids)
    assert len((out / "case_ids_main.txt").read_text().split()) == 28
    cases = json.loads((out / "cases.json").read_text())
    assert main(args) == 0  # the same selection again is fine
    assert json.loads((out / "cases.json").read_text()) == cases
    assert main(args + ["--dev"]) == 0
    assert len((out / "dev_case_ids.txt").read_text().split()) == 10 and (out / "dev_cases.json").exists()


def test_cli_refuses_to_change_a_frozen_selection(tmp_path):
    args = _write_inputs(tmp_path)
    main(args)
    with pytest.raises(SystemExit, match="frozen"):
        main(args + ["--seed", "7"])
