import json

from system.trace import Tracer, format_trace


def _lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def _fake_clock(*ticks):
    it = iter(ticks)
    return lambda: next(it)


def test_events_are_numbered_from_one_in_each_turn_and_written_at_once(tmp_path):
    tr = Tracer(tmp_path, session_id="S1")
    assert tr.start_turn("first question") == 1
    e1 = tr.record("model", "action", "ok", 12.5, arguments={"purpose": "action"})
    assert _lines(tr.path)[-1]["event_id"] == "EV-0001"  # on disk before the turn ends
    assert tr.start_turn("second question") == 2
    e2 = tr.record("model", "answer", "ok", 3.0)
    # each question is its own investigation: the same question always sees the same event IDs
    assert (e1.event_id, e1.turn, e2.event_id, e2.turn) == ("EV-0001", 1, "EV-0001", 2)
    assert [e.event_id for e in tr.turn_events()] == ["EV-0001"]
    lines = _lines(tr.path)
    assert [line["type"] for line in lines] == ["turn", "event", "turn", "event"]
    assert lines[0]["question"] == "first question" and lines[1]["session_id"] == "S1"


def test_the_session_record_and_each_answer_are_written_to_the_trace(tmp_path):
    tr = Tracer(tmp_path, session_id="S1")
    tr.write_session({"settings": {"seed": 42}})
    tr.start_turn("q")
    tr.record_answer("answered", "Two flows (EV-0002).", limit=None,
                     prepared={"system_prompt": "evaluated", "ms": 31000.0})
    lines = _lines(tr.path)
    assert lines[0] == {"type": "session", "session_id": "S1", "settings": {"seed": 42}}
    assert lines[2] == {"type": "answer", "session_id": "S1", "turn": 1, "status": "answered",
                        "answer": "Two flows (EV-0002).", "limit": None,
                        "prepared": {"system_prompt": "evaluated", "ms": 31000.0}}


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


def test_text_sent_to_the_model_is_kept_on_the_event_and_on_disk(tmp_path):
    tr = Tracer(tmp_path, session_id="S1")
    tr.start_turn("q")
    ev = tr.timed_call("tool", "query_flows", {"where": "1 = 1"}, lambda: {"matched": 1},
                       to_model=lambda e: f"{e.event_id} query_flows result:\n" + '{"matched":1}')
    assert ev.sent_to_model == 'EV-0001 query_flows result:\n{"matched":1}'
    assert _lines(tr.path)[-1]["sent_to_model"] == ev.sent_to_model
    rej = tr.record("model", "action", "rejected", 1.0, result="oops", to_model=lambda e: "Not JSON. Try again.")
    assert rej.sent_to_model == "Not JSON. Try again."


def test_format_trace_prints_model_responses_and_what_went_back_to_the_model(tmp_path):
    tr = Tracer(tmp_path, session_id="S1")
    tr.start_turn("q")
    tr.record("model", "action", "ok", 1500.0, result='{"thought": "t", "action": "query_flows", "args": {}}')
    tr.timed_call("tool", "query_flows", {"where": "1 = 1"}, lambda: {"matched": 1},
                  to_model=lambda e: f"{e.event_id} query_flows result:\n" + '{"matched":1,"flows":[{"flow_id":"x"}]}')
    tr.record("model", "action", "rejected", 900.0, result="no json", error="not JSON",
              to_model=lambda e: "Your reply was not a JSON action.")
    text = format_trace(tr.turn_events())
    assert 'model response: {"thought": "t", "action": "query_flows", "args": {}}' in text
    assert "sent to model:" in text and "EV-0002 query_flows result:" in text
    assert '"flow_id": "x"' in text           # the payload, pretty-printed
    assert "model response: no json" in text and "Your reply was not a JSON action." in text


def test_format_trace_pretty_prints_the_payload_and_keeps_the_budget_line(tmp_path):
    tr = Tracer(tmp_path, session_id="S1")
    tr.start_turn("q")
    tr.timed_call("tool", "query_flows", {"where": "1 = 1"}, lambda: {"matched": 1},
                  to_model=lambda e: f"{e.event_id} query_flows result:\n" + '{"matched":1}\n'
                                     "Budget: 3 of 4 model calls left; context 130 of 8192 tokens used.")
    text = format_trace(tr.turn_events())
    assert '"matched": 1' in text and "Budget: 3 of 4 model calls left" in text


class _Monitor:
    def __init__(self):
        self.calls = []

    def start(self, session_id, run, question, run_dir=None):
        self.calls.append(("start", run, run_dir))

    def stop(self, events):
        self.calls.append(("stop", [(e.kind, e.name) for e in events]))


def test_each_turn_is_an_investigation_with_its_own_id_and_folder(tmp_path):
    monitor = _Monitor()
    tr = Tracer(tmp_path / "runs", session_id="S1", monitor=monitor, investigations_dir=tmp_path / "inv")
    tr.start_turn("Investigate case-000101.", request={"category": "full_investigation", "case_id": None})
    assert tr.investigation_id == "INV-S1-001" and tr.investigation_dir == tmp_path / "inv" / "INV-S1-001"
    turn = _lines(tr.path)[0]
    assert turn["investigation_id"] == "INV-S1-001"
    assert turn["request"] == {"category": "full_investigation", "case_id": None}
    # the hardware results go into the investigation's folder
    assert monitor.calls == [("start", 1, tmp_path / "inv" / "INV-S1-001" / "hardware")]


def test_harness_steps_are_written_and_shaded_in_the_hardware_graphs(tmp_path):
    monitor = _Monitor()
    tr = Tracer(tmp_path, session_id="S1", monitor=monitor)
    tr.start_turn("q")
    tr.record_step("prepare", "2026-12-18T10:00:00.000+00:00", 30500.0, system_prompt="evaluated")
    tr.record("model", "answer", "ok", 900.0)
    tr.record_step("validate", "2026-12-18T10:00:32.000+00:00", 4.2)
    tr.end_turn()
    step = _lines(tr.path)[1]
    assert step == {"type": "step", "session_id": "S1", "turn": 1, "name": "prepare",
                    "started_at": "2026-12-18T10:00:00.000+00:00", "duration_ms": 30500.0,
                    "system_prompt": "evaluated"}
    assert monitor.calls[-1] == ("stop", [("model", "answer"), ("step", "prepare"), ("step", "validate")])
    assert tr.investigation_dir is None  # no investigations folder: nothing is written


def test_the_records_of_the_current_turn_can_be_read_back(tmp_path):
    tr = Tracer(tmp_path, session_id="S1")
    tr.write_session({"model": "m"})
    tr.start_turn("first")
    tr.record("model", "answer", "ok", 1.0)
    tr.record_answer("completed", "A.", None, response={"answer": "A."}, validation={"complete": True})
    tr.start_turn("second")
    tr.record("model", "answer", "ok", 1.0)
    assert [r["type"] for r in tr.turn_records()] == ["turn", "event"]
    assert tr.turn_records()[0]["question"] == "second"
    answer = [r for r in _lines(tr.path) if r["type"] == "answer"][0]
    assert answer["response"] == {"answer": "A."} and answer["validation"] == {"complete": True}
