import io
import json

from system.chat import main as chat
from system.replay import main as replay
from tests.system.test_agent import FakeModel, answer, query
from tests.system.test_chat import config_file  # noqa: F401 - the same test setup as the chat


def _chat(config_file, monkeypatch, questions, replies, *flags):
    monkeypatch.setattr("sys.stdin", io.StringIO("".join(q + "\n" for q in questions)))
    assert chat(["--config", str(config_file), "--category", "flow_query", *flags], model=FakeModel(replies)) == 0
    return next((config_file.parent / "runs").glob("*.jsonl"))


REPLIES = [query("conn_state = 'REJ'"), answer("Two rejected flows (EV-0002)."), answer("Hello.")]


def test_replay_with_the_same_replies_reproduces_every_question(config_file, monkeypatch, capsys):
    trace = _chat(config_file, monkeypatch, ["Rejected flows?", "Hi"], REPLIES)
    capsys.readouterr()
    assert replay([str(trace), "--config", str(config_file)], model=FakeModel(REPLIES)) == 0
    out = capsys.readouterr().out
    assert "question 1: same (3 events, same answer)" in out and "question 2: same (1 events, same answer)" in out
    assert "2 of 2 questions reproduced" in out
    replays = list((config_file.parent / "replay").glob("*.jsonl"))
    assert len(replays) == 1 and str(replays[0]) in out


def test_replay_names_the_first_step_that_differs(config_file, monkeypatch, capsys):
    trace = _chat(config_file, monkeypatch, ["Rejected flows?", "Hi"], REPLIES)
    capsys.readouterr()
    other = [query("conn_state = 'S0'"), answer("None."), answer("Hello.")]
    assert replay([str(trace), "--config", str(config_file)], model=FakeModel(other)) == 1
    out = capsys.readouterr().out
    assert "question 1: differs at EV-0001" in out and "conn_state = 'S0'" in out
    assert "question 2: same" in out and "1 of 2 questions reproduced" in out


def test_replay_uses_the_recorded_settings_and_request(config_file, monkeypatch, capsys):
    trace = _chat(config_file, monkeypatch, ["Hi"], [answer("Hello.")], "--max-calls", "3")
    fake = FakeModel([answer("Hello.")])
    assert replay([str(trace), "--config", str(config_file)], model=fake) == 0
    first = fake.calls[0]["messages"][1]["content"]
    assert "Budget: 3 model calls" in first and "Category: flow_query." in first  # the category fixed in that run


def test_replay_warns_when_a_file_changed_since_the_run(config_file, monkeypatch, capsys):
    trace = _chat(config_file, monkeypatch, ["Hi"], [answer("Hello.")])
    prompt = config_file.parent / "prompt.txt"
    prompt.write_text("SYS, edited")
    capsys.readouterr()
    replay([str(trace), "--config", str(config_file)], model=FakeModel([answer("Hello.")]))
    assert "warning: prompt changed since that run" in capsys.readouterr().out


def test_replay_of_a_trace_without_a_session_record_is_refused(tmp_path, config_file, capsys):
    old = tmp_path / "old.jsonl"
    old.write_text(json.dumps({"type": "turn", "turn": 1, "question": "q"}) + "\n")
    assert replay([str(old), "--config", str(config_file)], model=FakeModel([])) == 2
    assert "no session record" in capsys.readouterr().out
