import json

import pytest

from agent.config import CLASSES
from agent.tools import DETECTOR_NOTE, ArgumentError, Toolbox, ToolError, run_detector
from detector.config import CASE_FORBIDDEN
from detector.io import read_jsonl


def test_run_detector_matches_stored_predictions(artifacts, store):
    preds = {p["case_id"]: p for p in read_jsonl(artifacts / "detector" / "predictions.jsonl")}
    for case_id in list(preds)[:40]:
        r = run_detector(store, case_id)
        assert r["case_id"] == case_id
        assert r["predicted_class"] == preds[case_id]["predicted_class"]
        assert r["class_scores"] == pytest.approx(preds[case_id]["class_scores"])
        assert list(r["class_scores"]) == list(CLASSES)
        s = sorted(r["class_scores"].values(), reverse=True)
        assert r["margin"] == pytest.approx(s[0] - s[1]) and r["low_margin"] == (r["margin"] < 0.2)
        assert r["runner_up"] != r["predicted_class"]
        assert r["class_scores"][r["runner_up"]] == pytest.approx(s[1])
        assert r["note"] == DETECTOR_NOTE and r["model_id"] == store.model_id


def test_check_rejects_other_case_and_bad_args(store):
    tb = Toolbox(store)
    cid, other = store.case_ids[0], store.case_ids[1]
    assert tb.check("run_detector", {"case_id": cid}, case_id=cid) == {"case_id": cid}
    for name, args in [("run_detector", {"case_id": "case-999999"}), ("run_detector", {}),
                       ("run_detector", {"case_id": cid, "x": 1}), ("nope", {"case_id": cid}),
                       ("run_detector", {"case_id": "../evaluator"}), ("run_detector", {"case_id": 7}),
                       ("run_detector", "case")]:
        with pytest.raises(ArgumentError):
            tb.check(name, args, case_id=cid)
    with pytest.raises(ArgumentError, match="only"):
        tb.check("run_detector", {"case_id": other}, case_id=cid)


def test_unavailable_tool_raises_injected_error(store):
    cid = store.case_ids[0]
    tb = Toolbox(store, unavailable=["run_detector"])
    assert "run_detector" in tb.names
    with pytest.raises(ToolError) as e:
        tb.run("run_detector", {"case_id": cid})
    assert e.value.injected and "unavailable" in str(e.value)


def test_unexpected_tool_exception_becomes_tool_error(store):
    tb = Toolbox(store)
    with pytest.raises(ToolError) as e:
        tb.run("run_detector", {"case_id": "case-999999"})
    assert not e.value.injected


def _keys(obj) -> set:
    if isinstance(obj, dict):
        return set(obj) | set().union(*(_keys(v) for v in obj.values()))
    if isinstance(obj, list):
        return set().union(*(_keys(v) for v in obj)) if obj else set()
    return set()


def test_no_tool_result_contains_label_fields(store):
    tb = Toolbox(store)
    for cid in store.case_ids[:30]:
        for name in tb.names:
            if name == "search_knowledge":
                continue
            r = tb.run(name, tb.check(name, {"case_id": cid}, case_id=cid))
            assert not _keys(r) & (CASE_FORBIDDEN | {"true_class"}), name
            assert "true_class" not in json.dumps(r)
