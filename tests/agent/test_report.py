import json
from pathlib import Path

import pytest

from agent.config import DECISIONS
from agent.harness import investigate
from agent.knowledge import load_passages
from agent.report import NEXT_STEPS, render_report
from agent.tools import Toolbox
from agent.trace import TraceWriter
from tests.agent.conftest import REPO, ScriptedModel, action, assessment, synthetic_case


@pytest.fixture
def result(make_config, tmp_path, artifacts):
    def _result(outputs=None):
        cid = synthetic_case(artifacts, "syn_flood")
        outputs = outputs or [action("run_detector", case_id=cid), action("inspect_traffic", case_id=cid),
                              action("search_knowledge", query="SYN flood half-open"), action("final"), assessment()]
        config = make_config(prefetch=())
        return investigate(cid, config, ScriptedModel(outputs), Toolbox.from_config(config),
                           TraceWriter(tmp_path / "t.jsonl", "R"), "R")
    return _result


@pytest.fixture
def passages(knowledge_file):
    return {p["passage_id"]: p for p in load_passages(knowledge_file)}


def test_report_sections(result, passages):
    r = result()
    md = render_report(r.assessment, r.evidence, passages, "runs/R/traces.jsonl")
    headings = ["Classifier output (not the certainty of this assessment)", "Evidence", "Observed behaviour",
                "Model evidence", "Security interpretation", "Uncertainty", "Sources", "Validation", "Next steps",
                "Rerun"]
    lines = [line.lstrip("#").strip() for line in md.splitlines() if line.startswith("#")]
    positions = [next(i for i, line in enumerate(lines) if line.startswith(h)) for h in headings]
    assert positions == sorted(positions)
    assert r.assessment["case_id"] in md.splitlines()[0]
    j = json.loads(assessment())["justification"]
    for claim in [c["claim"] for s in ("observed_behaviour", "security_interpretation", "uncertainty") for c in j[s]] + \
            [c["claim"] for c in j["model_evidence"]["claims"]]:
        assert claim in md
    assert "[E2]" in md and "[TINY-SYN-01]" in md and "https://example.org/syn" in md
    assert "python -m agent.investigate" in md and "runs/R/traces.jsonl" in md
    assert "not findings about this case" in md
    assert "UNSUPPORTED" not in md


def test_report_marks_unsupported(result, passages):
    r = result()
    a = dict(r.assessment, validation={**r.assessment["validation"], "unsupported": [["observed_behaviour", 0]]})
    md = render_report(a, r.evidence, passages, "t.jsonl")
    claim = json.loads(assessment())["justification"]["observed_behaviour"][0]["claim"]
    assert f"**UNSUPPORTED:** {claim}" in md
    assert md.count("UNSUPPORTED") == 1


def test_report_for_harness_fallback(result, passages):
    r = result(["nonsense", "more nonsense"])
    md = render_report(r.assessment, r.evidence, passages, "t.jsonl")
    assert "insufficient_evidence" in md and "harness" in md and "agent_error" in md
    assert "No detector result" in md


def test_report_shows_failed_evidence(result, passages, artifacts):
    cid = synthetic_case(artifacts, "syn_flood")
    r = result([action("run_detector", case_id=cid), action("search_knowledge", query="zzzz"),
                action("final"), assessment(observed_behaviour=[], security_interpretation=[])])
    md = render_report(r.assessment, r.evidence, passages, "t.jsonl")
    assert "predicted syn_flood" in md  # the summarise line for run_detector


def test_next_steps_cite_real_passages():
    ids = {p["passage_id"] for p in load_passages(REPO / "knowledge" / "passages.jsonl")}
    assert set(NEXT_STEPS) == set(DECISIONS)
    for decision in DECISIONS:
        cited = [pid for _, pid in NEXT_STEPS[decision] if pid]
        assert set(cited) <= ids and (cited or decision == "benign")
    assert all(pid is None for _, pid in NEXT_STEPS["benign"])
