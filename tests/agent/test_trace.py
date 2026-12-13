import re

from agent.trace import REQUIRED_KEYS, TraceWriter, read_trace


def test_trace_event_has_required_keys(tmp_path):
    w = TraceWriter(tmp_path / "runs" / "t.jsonl", "R1")
    w.event(investigation_id="R1-case-000001", call_id="C1", step=0, type="tool", caller="harness", status="ok",
            duration_ms=1.5, tool="run_detector", arguments={"case_id": "case-000001"}, evidence_id="E1",
            result={"a": 1})
    w.event(investigation_id="R1-case-000001", call_id="C2", step=1, type="model", caller="model", status="rejected",
            duration_ms=2.0, tokens={"prompt": 3, "completion": 4}, extra_field="x")
    events = read_trace(tmp_path / "runs" / "t.jsonl")
    assert len(events) == 2 and all(set(REQUIRED_KEYS) <= set(e) for e in events)
    assert events[0]["run_id"] == "R1" and events[1]["extra_field"] == "x" and events[1]["tool"] is None
    assert all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", e["timestamp"]) for e in events)
