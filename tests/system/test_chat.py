import io
import json

import pytest

from system.chat import main
from tests.system.test_agent import FakeModel, answer, query
from tests.system.test_config import VALID


@pytest.fixture
def config_file(tmp_path, flow_db, reference_file, trained_detector):
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("SYS")
    data = {**VALID, "db_path": str(flow_db), "benign_reference_path": str(reference_file),
            "prompt_path": str(prompt), "trace_dir": str(tmp_path / "runs"), "model_path": str(tmp_path / "m.gguf"),
            "detector_dir": str(trained_detector[0])}
    path = tmp_path / "system.json"
    path.write_text(json.dumps(data))
    return path


def test_chat_prints_each_answer_with_its_trace(config_file, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("sys.stdin", io.StringIO("Find rejected connections.\n/exit\n"))
    fake = FakeModel([query("conn_state = 'REJ'"), answer("Two rejected flows (EV-0002).")])
    assert main(["--config", str(config_file)], model=fake) == 0
    out = capsys.readouterr().out
    assert "6 dev flows" in out and "detector: model_id" in out
    assert "agent> Two rejected flows (EV-0002)." in out
    assert "trace: 3 events" in out and "EV-0002  tool" in out and "conn_state = 'REJ'" in out
    assert 'model response: {"thought": "look", "action": "query_flows"' in out
    assert "sent to model:" in out and '"flow_id": "case-000101"' in out
    traces = list((tmp_path / "runs").glob("*.jsonl"))
    assert len(traces) == 1 and str(traces[0]) in out


def test_reset_command_clears_history(config_file, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("first\n/reset\nsecond\n"))
    fake = FakeModel([answer("A."), answer("B.")])
    main(["--config", str(config_file)], model=fake)
    assert [m["role"] for m in fake.calls[1]["messages"]] == ["system", "user"]
    assert "history cleared" in capsys.readouterr().out


def test_missing_database_says_which_script_to_run(config_file, tmp_path, capsys):
    data = json.loads(config_file.read_text())
    data["db_path"] = str(tmp_path / "none.sqlite")
    config_file.write_text(json.dumps(data))
    assert main(["--config", str(config_file)], model=FakeModel([])) == 1
    assert "generate_dataset.sh" in capsys.readouterr().out
