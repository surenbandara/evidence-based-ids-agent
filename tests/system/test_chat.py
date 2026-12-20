import io
import json

import pytest

from system.chat import _report_hardware, main
from tests.system.test_agent import FakeModel, answer, first, query
from tests.system.test_config import VALID


@pytest.fixture
def config_file(tmp_path, flow_db, reference_file, trained_detector, knowledge_file):
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("SYS")
    data = {**VALID, "db_path": str(flow_db), "benign_reference_path": str(reference_file),
            "prompt_path": str(prompt), "trace_dir": str(tmp_path / "runs"), "model_path": str(tmp_path / "m.gguf"),
            "investigations_dir": str(tmp_path / "inv"),
            "detector_dir": str(trained_detector[0]), "knowledge_path": str(knowledge_file)}
    path = tmp_path / "system.json"
    path.write_text(json.dumps(data))
    return path


def test_chat_prints_each_answer_with_its_trace_and_report(config_file, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("sys.stdin", io.StringIO("Find rejected connections.\n/exit\n"))
    fake = FakeModel([first(query("conn_state = 'REJ'"), "flow_query"), answer("Two rejected flows (EV-0002).")])
    assert main(["--config", str(config_file)], model=fake) == 0
    out = capsys.readouterr().out
    assert "6 dev flows" in out and "detector: model_id" in out
    assert "agent> Two rejected flows (EV-0002)." in out
    assert "trace: 3 events" in out and "EV-0002  tool" in out and "conn_state = 'REJ'" in out
    assert "system prompt: read for this question in " in out  # the warm-up, outside the events
    assert 'model response: {"thought": "look", "query_category": "flow_query", "action": "query_flows"' in out
    assert "sent to model:" in out and '"saved": 2' in out and '"flow_id"' not in out
    traces = list((tmp_path / "runs").glob("*.jsonl"))
    assert len(traces) == 1 and str(traces[0]) in out
    inv = f"INV-{traces[0].stem}-001"
    assert f"# Investigation {inv}" in out and f"investigation: {inv} (completed)" in out
    assert (tmp_path / "inv" / inv / "report.md").is_file()


def test_limits_can_be_set_on_the_command_line(config_file, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("sys.stdin", io.StringIO("first\n"))
    fake = FakeModel([answer("A.")])
    assert main(["--config", str(config_file), "--max-calls", "3", "--max-seconds", "90", "--max-tokens", "200",
                 "--category", "flow_query"], model=fake) == 0
    assert "limits per question: 3 model calls, 90 s, 200 tokens per reply, context 8192 tokens" in capsys.readouterr().out
    assert fake.calls[0]["max_tokens"] == 200 and "Budget: 3 model calls" in fake.calls[0]["messages"][1]["content"]
    session = json.loads(next((tmp_path / "runs").glob("*.jsonl")).read_text().splitlines()[0])
    assert session["type"] == "session" and session["settings"]["max_model_calls"] == 3
    assert session["settings"]["max_seconds"] == 90.0 and session["settings"]["max_tokens"] == 200


def test_compaction_can_be_set_on_the_command_line_and_is_recorded(config_file, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("sys.stdin", io.StringIO("first\n"))
    assert main(["--config", str(config_file), "--compact-at", "0.5", "--category", "flow_query"],
                model=FakeModel([answer("A.")])) == 0
    assert "compaction: at 50% of the context" in capsys.readouterr().out
    session = json.loads(next((tmp_path / "runs").glob("*.jsonl")).read_text().splitlines()[0])
    assert session["settings"]["compact_at"] == 0.5 and session["settings"]["reply_format"] == "thought"


def test_each_question_is_answered_on_its_own(config_file, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("first\nsecond\n"))
    fake = FakeModel([answer("A."), answer("B.")])
    main(["--config", str(config_file), "--category", "flow_query"], model=fake)
    assert [m["role"] for m in fake.calls[1]["messages"]] == ["system", "user"]
    out = capsys.readouterr().out
    assert "each question is answered on its own" in out and "system prompt: kept from an earlier question (" in out


def test_missing_database_says_which_script_to_run(config_file, tmp_path, capsys):
    data = json.loads(config_file.read_text())
    data["db_path"] = str(tmp_path / "none.sqlite")
    config_file.write_text(json.dumps(data))
    assert main(["--config", str(config_file)], model=FakeModel([])) == 1
    assert "generate_dataset.sh" in capsys.readouterr().out


def test_chat_with_hw_mon_writes_one_hardware_run_per_question(config_file, monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("HW_MON", "1")
    monkeypatch.setattr("sys.stdin", io.StringIO("first question\nsecond question\n/exit\n"))
    assert main(["--config", str(config_file), "--category", "flow_query"],
                model=FakeModel([answer("A."), answer("B.")])) == 0
    session = next((tmp_path / "runs").glob("*.jsonl")).stem
    runs = [tmp_path / "inv" / f"INV-{session}-{n:03d}" / "hardware" for n in (1, 2)]
    questions = [json.loads((run / "summary.json").read_text())["question"] for run in runs]
    assert questions == ["first question", "second question"]
    out = capsys.readouterr().out
    # each question's hardware folder (inside its investigation's folder) is reported before the next question
    first, second = f"hardware: {runs[0]}", f"hardware: {runs[1]}"
    assert out.index("agent> A.") < out.index(first) < out.index("you> second question") < out.index(second)
    # CodeCarbon's energy for the question, with whether its CPU part was measured or estimated
    line = out[out.index(first):].splitlines()[0]
    energy = json.loads((runs[0] / "summary.json").read_text())["energy"]
    assert f"CodeCarbon {energy['total_j']:g} J" in line and ("CPU measured" in line or "CPU estimated" in line)


class _FinishedRun:
    def __init__(self, run_dir, summary):
        self.result = (run_dir, summary)

    def wait(self):
        return self.result


def _summary(start, end, energy, throttling):
    return {"images": ["x.png"] * 7, "battery_energy": energy, "throttling": throttling,
            "conditions": {"start": {"power_source": start}, "end": {"power_source": end}}}


_CALM = {"package_events": 0, "package_ms": 0, "core_events": 0, "cores_throttled": 0, "worst_core_ms": 0}


@pytest.mark.parametrize("summary, says", [
    (_summary("battery", "battery", {"total_j": 512.3, "measured_s": 60.0, "by_step": {}},
              {**_CALM, "core_events": 4, "cores_throttled": 2, "worst_core_ms": 1200}),
     "7 graphs; on battery: 512.3 J"),
    (_summary("mains", "mains", None, _CALM), "7 graphs; on mains: no energy reading"),
    (_summary("battery", "mains", {"total_j": 80.0, "measured_s": 9.0, "by_step": {}}, None),
     "7 graphs; power source changed: battery -> mains; on battery: 80 J"),
])
def test_hardware_line_names_energy_and_power_source(summary, says, capsys, tmp_path):
    _report_hardware(_FinishedRun(tmp_path, summary))
    assert capsys.readouterr().out == f"hardware: {tmp_path} ({says})\n"
