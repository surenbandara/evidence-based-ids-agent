import json

import pytest

from agent.knowledge import search_knowledge
from agent.observations import fmt, render_observation, summarise
from agent.tools import DETECTOR_NOTE, Toolbox
from tests.agent.conftest import synthetic_case


@pytest.mark.parametrize("x,s", [(0.993217, "0.993"), (40.0, "40"), (0.000299, "0.000299"), (527.25, "527"),
                                 (1278.0, "1278"), (0.0, "0"), (-0.0123456, "-0.0123"), (12866, "12866"), (-0.0, "0")])
def test_fmt(x, s):
    assert fmt(x) == s


def _result(store, tool, cid):
    tb = Toolbox(store)
    return tb.run(tool, tb.check(tool, {"case_id": cid}, case_id=cid))


def test_full_roundtrip(store):
    cid = store.case_ids[0]
    r = _result(store, "inspect_traffic", cid)
    text = render_observation("E2", "inspect_traffic", "ok", r, None, "full")
    head, body = text.split("\n", 1)
    assert head == "Observation E2 (inspect_traffic, ok):" and json.loads(body) == r


def test_compact_detector_low_margin():
    r = {"case_id": "case-000001", "predicted_class": "port_scan", "runner_up": "syn_flood", "margin": 0.1,
         "low_margin": True, "class_scores": {"benign": 0.0, "syn_flood": 0.45, "port_scan": 0.55, "ftp_bruteforce": 0.0},
         "model_id": "abc", "note": DETECTOR_NOTE}
    text = render_observation("E1", "run_detector", "ok", r, None, "compact")
    assert text.startswith("Observation E1 (run_detector, ok):\n")
    assert "LOW MARGIN" in text and all(c in text for c in r["class_scores"]) and "0.55" in text and DETECTOR_NOTE in text
    r["low_margin"] = False
    assert "LOW MARGIN" not in render_observation("E1", "run_detector", "ok", r, None, "compact")


def test_compact_inspect_mentions_unusual_fields(artifacts, store):
    cid = synthetic_case(artifacts, "syn_flood")
    r = _result(store, "inspect_traffic", cid)
    text = render_observation("E2", "inspect_traffic", "ok", r, None, "compact")
    assert "REJ" in text and "Connection attempt rejected." in text and "40" in text and "SYN" in text
    for name, item in r["benign_comparison"]["numeric"].items():
        if item["band"] != "p25_p75":
            assert f"{name} {fmt(item['value'])}: {item['text']}" in text
    assert "0%" in text  # history Sr never seen in benign training data


def test_compact_explain(store):
    r = _result(store, "explain_prediction", store.case_ids[0])
    text = render_observation("E3", "explain_prediction", "ok", r, None, "compact")
    assert r["explained_class"] in text and "probability" in text
    assert all(f["description"] in text for f in r["top_features"])


def test_compact_search_shows_full_text(tiny_index):
    r = search_knowledge(tiny_index, "SYN flood port scan", 3)
    text = render_observation("E4", "search_knowledge", "ok", r, None, "compact")
    assert all(p["text"] in text and f"[{p['passage_id']}]" in text for p in r["results"])
    empty = render_observation("E4", "search_knowledge", "ok", search_knowledge(tiny_index, "zzzz", 3), None, "compact")
    assert "No passages matched" in empty


def test_error_observation():
    assert render_observation("E2", "inspect_traffic", "error", None, "boom", "compact") == \
        "Observation E2 (inspect_traffic, error):\ntool failed: boom"
    assert render_observation("E2", "inspect_traffic", "timeout", None, "timed out", "full") == \
        "Observation E2 (inspect_traffic, timeout):\ntool failed: timed out"


def test_compact_is_shorter_than_full(store):
    cid = store.case_ids[0]
    for tool in ("inspect_traffic", "explain_prediction"):
        r = _result(store, tool, cid)
        assert len(render_observation("E1", tool, "ok", r, None, "compact")) < \
            len(render_observation("E1", tool, "ok", r, None, "full"))


def test_summarise(store, tiny_index):
    cid = store.case_ids[0]
    d = _result(store, "run_detector", cid)
    assert summarise("run_detector", d).startswith(f"predicted {d['predicted_class']}, score ")
    assert summarise("search_knowledge", search_knowledge(tiny_index, "FTP password SYN", 2)).startswith("2 passages: TINY-FTP-01")
    assert summarise("inspect_traffic", _result(store, "inspect_traffic", cid))
    assert summarise("explain_prediction", _result(store, "explain_prediction", cid))
