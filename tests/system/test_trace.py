import json

from system.trace import Tracer, format_trace


def _lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def _fake_clock(*ticks):
    it = iter(ticks)
    return lambda: next(it)


def test_events_are_numbered_across_turns_and_written_at_once(tmp_path):
    tr = Tracer(tmp_path, session_id="S1")
    assert tr.start_turn("first question") == 1
    e1 = tr.record("model", "action", "ok", 12.5, arguments={"purpose": "action"})
    assert _lines(tr.path)[-1]["event_id"] == "EV-0001"  # on disk before the turn ends
    assert tr.start_turn("second question") == 2
    e2 = tr.record("model", "answer", "ok", 3.0)
    assert (e1.event_id, e1.turn, e2.event_id, e2.turn) == ("EV-0001", 1, "EV-0002", 2)
    assert [e.event_id for e in tr.turn_events()] == ["EV-0002"]
    lines = _lines(tr.path)
    assert [line["type"] for line in lines] == ["turn", "event", "turn", "event"]
    assert lines[0]["question"] == "first question" and lines[1]["session_id"] == "S1"


def test_timed_call_records_success_with_run_time_and_result(tmp_path):
    tr = Tracer(tmp_path, session_id="S1", perf=_fake_clock(10.0, 10.25))
    tr.start_turn("q")
    ev = tr.timed_call("tool", "query_flows", {"where": "1 = 1"}, lambda: {"matched": 3},
                       summarize=lambda r: {"matched": r["matched"]})
    assert ev.status == "ok" and ev.result == {"matched": 3} and ev.error is None
    assert ev.duration_ms == 250.0 and ev.summary == {"matched": 3} and ev.arguments == {"where": "1 = 1"}
    saved = _lines(tr.path)[-1]
    assert saved["result"] == {"matched": 3} and saved["duration_ms"] == 250.0 and saved["started_at"]


def test_timed_call_records_failure_without_raising(tmp_path):
    tr = Tracer(tmp_path, session_id="S1")
    tr.start_turn("q")

    def broken():
        raise ValueError("SQL error: no such column: x")

    ev = tr.timed_call("tool", "query_flows", {"where": "x = 1"}, broken)
    assert ev.status == "error" and ev.result is None and ev.error == "SQL error: no such column: x"
    assert _lines(tr.path)[-1]["status"] == "error"


def test_format_trace_shows_what_ran_how_long_and_the_outcome(tmp_path):
    tr = Tracer(tmp_path, session_id="S1")
    tr.start_turn("q")
    tr.record("model", "action", "ok", 4120.0, tokens={"prompt": 812, "completion": 61},
              summary={"action": "query_flows"})
    tr.record("tool", "query_flows", "ok", 2.3, arguments={"where": "conn_state = 'REJ'", "limit": 5},
              summary={"matched": 3, "returned": ["case-000101", "case-000104"]})
    tr.record("tool", "query_flows", "error", 0.4, arguments={"where": "x = 1", "limit": 5}, error="no such column")
    text = format_trace(tr.turn_events())
    lines = text.splitlines()
    assert "EV-0001" in lines[1] and "model" in lines[1] and "4.12 s" in lines[1] and "812" in lines[1]
    assert "EV-0002" in lines[2] and "query_flows" in lines[2] and "2.3 ms" in lines[2]
    assert "conn_state = 'REJ'" in lines[2] and "matched 3" in lines[2]
    assert "EV-0003" in lines[3] and "error" in lines[3] and "no such column" in lines[3]
