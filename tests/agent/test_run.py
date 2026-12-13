import json
from types import SimpleNamespace

import pytest

import agent.investigate as inv
from agent.run import energy_mode, main, read_case_ids, run_cases
from agent.tools import Toolbox
from tests.agent.conftest import REPO, ScriptedModel, action, assessment, synthetic_case


class FakeTracker:
    def __init__(self):
        self.events = []

    def start(self):
        self.events.append("start")

    def start_task(self, name):
        self.events.append(f"start_task {name}")

    def stop_task(self):
        self.events.append("stop_task")
        return SimpleNamespace(energy_consumed=0.001)

    def stop(self):
        self.events.append("stop")


def happy(cid):
    return [action("run_detector", case_id=cid), action("inspect_traffic", case_id=cid),
            action("search_knowledge", query="SYN flood half-open"), action("final"), assessment()]


@pytest.fixture
def two_cases(artifacts):
    return synthetic_case(artifacts, "syn_flood"), synthetic_case(artifacts, "benign")


def test_run_summary(tmp_path, make_config, two_cases):
    c1, c2 = two_cases
    config = make_config(prefetch=())
    tracker = FakeTracker()
    s = run_cases(config, [c1, c2], tmp_path, "R", ScriptedModel(happy(c1) + happy(c2)), Toolbox.from_config(config),
                  tracker=tracker)
    assert s["run_id"] == "R" and s["config_name"] == "efficient"
    assert s["n_cases"] == 2 and s["energy_kwh_total"] == pytest.approx(0.002) and s["peak_rss_mb"] > 0
    assert s["energy_mode"] in ("rapl", "estimate") and s["codecarbon_version"]
    assert [i["case_id"] for i in s["investigations"]] == [c1, c2]
    first = s["investigations"][0]
    assert first["investigation_id"] == f"R-{c1}" and first["status"] == "completed" and first["decision"] == "syn_flood"
    assert first["model_calls"] == 5 and first["tool_calls"] == 3 and first["completion_tokens"] > 0
    assert first["energy_kwh"] == pytest.approx(0.001) and first["error"] is None and first["seconds"] >= 0
    assert tracker.events == ["start", f"start_task {c1}", "stop_task", f"start_task {c2}", "stop_task", "stop"]
    assert json.loads((tmp_path / "R" / "run_summary.json").read_text()) == s


def test_crashing_case_does_not_stop_the_batch(tmp_path, make_config, two_cases):
    c1, c2 = two_cases
    config = make_config(prefetch=())
    tracker = FakeTracker()
    s = run_cases(config, [c1, c2], tmp_path, "R", ScriptedModel([RuntimeError("boom")] + happy(c2)),
                  Toolbox.from_config(config), tracker=tracker)
    bad, good = s["investigations"]
    assert bad["status"] == "harness_error" and "boom" in bad["error"] and bad["decision"] is None
    assert bad["energy_kwh"] == pytest.approx(0.001)
    assert good["status"] == "completed"
    assert tracker.events.count("stop_task") == 2


def test_without_tracker_energy_is_null(tmp_path, make_config, two_cases):
    c1, _ = two_cases
    config = make_config(prefetch=())
    s = run_cases(config, [c1], tmp_path, "R", ScriptedModel(happy(c1)), Toolbox.from_config(config))
    assert s["energy_kwh_total"] is None and s["investigations"][0]["energy_kwh"] is None
    assert s["energy_mode"] is None


def test_tracker_without_a_reading(tmp_path, make_config, two_cases):
    """CodeCarbon's stop_task returns None when it could not measure (for example, another instance holds the lock)."""
    c1, _ = two_cases
    config = make_config(prefetch=())
    tracker = FakeTracker()
    tracker.stop_task = lambda: None
    s = run_cases(config, [c1], tmp_path, "R", ScriptedModel(happy(c1)), Toolbox.from_config(config), tracker=tracker)
    assert s["investigations"][0]["energy_kwh"] is None and s["energy_kwh_total"] is None


def test_energy_mode(tmp_path):
    f = tmp_path / "energy_uj"
    f.write_text("1")
    assert energy_mode(str(f)) == "rapl" and energy_mode(str(tmp_path / "missing")) == "estimate"


def test_cases_file_parsing(tmp_path):
    f = tmp_path / "ids.txt"
    f.write_text("  case-000001 \n\ncase-000002\n")
    assert read_case_ids(f) == ["case-000001", "case-000002"]
    f.write_text("case-000001\nlabels.jsonl\n")
    with pytest.raises(SystemExit, match="line 2"):
        read_case_ids(f)
    f.write_text("case-000001\ncase-000001\n")
    with pytest.raises(SystemExit, match="twice"):
        read_case_ids(f)


def test_main_no_energy(monkeypatch, tmp_path, make_config, two_cases, capsys):
    c1, _ = two_cases
    config = make_config(prefetch=())
    cfg = json.loads((REPO / "configs" / "efficient.json").read_text())
    cfg.update(model_path=str(config.model_path), detector_dir=str(config.detector_dir),
               knowledge_path=str(config.knowledge_path), prefetch=[])
    (tmp_path / "cfg.json").write_text(json.dumps(cfg))
    (tmp_path / "ids.txt").write_text(c1 + "\n")
    monkeypatch.setattr(inv, "load_model", lambda config: ScriptedModel(happy(c1)))
    assert main(["--config", str(tmp_path / "cfg.json"), "--cases", str(tmp_path / "ids.txt"),
                 "--out", str(tmp_path / "runs"), "--run-id", "B", "--no-energy"]) == 0
    s = json.loads((tmp_path / "runs" / "B" / "run_summary.json").read_text())
    assert s["n_cases"] == 1 and s["energy_kwh_total"] is None
    assert "run_summary.json" in capsys.readouterr().out
