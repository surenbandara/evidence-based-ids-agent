import json

import pytest

import agent.investigate as inv
from agent.config import load_config
from agent.investigate import config_record, investigate_cases, main
from agent.tools import Toolbox
from agent.trace import read_trace
from tests.agent.conftest import REPO, ScriptedModel, action, assessment, synthetic_case


def outputs(cid):
    return [action("run_detector", case_id=cid), action("inspect_traffic", case_id=cid),
            action("search_knowledge", query="SYN flood half-open"), action("final"), assessment()]


def test_investigate_cases_writes_run_folder(tmp_path, make_config, artifacts):
    cid = synthetic_case(artifacts, "syn_flood")
    config = make_config(prefetch=())
    out = investigate_cases(config, [cid], tmp_path, "R1", ScriptedModel(outputs(cid)), Toolbox.from_config(config))
    run = tmp_path / "R1"
    assert (run / "config.json").exists() and (run / "traces.jsonl").exists()
    assert (run / "assessments" / f"R1-{cid}.json").exists() and (run / "reports" / f"R1-{cid}.md").exists()
    assert json.loads((run / "config.json").read_text())["config"]["name"] == config.name
    assert out[0]["case_id"] == cid and out[0]["status"] == "completed"
    saved = json.loads((run / "assessments" / f"R1-{cid}.json").read_text())
    assert saved == out[0]


def test_investigate_cases_appends_and_keeps_config(tmp_path, make_config, artifacts):
    cid = synthetic_case(artifacts, "syn_flood")
    other = synthetic_case(artifacts, "benign")
    config = make_config(prefetch=())
    toolbox = Toolbox.from_config(config)
    investigate_cases(config, [cid], tmp_path, "R1", ScriptedModel(outputs(cid)), toolbox)
    (tmp_path / "R1" / "config.json").write_text('{"kept": true}')
    investigate_cases(config, [other], tmp_path, "R1", ScriptedModel(["x", "y"]), toolbox)
    assert json.loads((tmp_path / "R1" / "config.json").read_text()) == {"kept": True}
    ids = {e["investigation_id"] for e in read_trace(tmp_path / "R1" / "traces.jsonl")}
    assert ids == {f"R1-{cid}", f"R1-{other}"}


def test_config_record(make_config):
    rec = config_record(make_config())
    assert rec["config"]["budgets"]["max_tool_calls"] == 6 and rec["config"]["prefetch"] == ["run_detector",
                                                                                            "inspect_traffic"]
    assert isinstance(rec["model_sha256"], str) and len(rec["model_sha256"]) == 64  # the stand-in file exists
    for name in ("python", "llama_cpp", "numpy", "scikit-learn", "shap", "codecarbon"):
        assert rec["versions"][name]
    assert rec["n_threads"] == 6 and rec["seed"] == 42
    json.dumps(rec, allow_nan=False)


def test_config_record_missing_model(make_config, tmp_path):
    assert config_record(make_config(model_path=tmp_path / "absent.gguf"))["model_sha256"] is None


def test_main_uses_load_model(monkeypatch, tmp_path, make_config, artifacts, capsys):
    cid = synthetic_case(artifacts, "syn_flood")
    config = make_config(prefetch=())
    cfg_path = tmp_path / "cfg.json"
    data = json.loads((REPO / "configs" / "efficient.json").read_text())
    data.update(model_path=str(config.model_path), detector_dir=str(config.detector_dir),
                knowledge_path=str(config.knowledge_path), prefetch=[])
    cfg_path.write_text(json.dumps(data))
    monkeypatch.setattr(inv, "load_model", lambda config: ScriptedModel(outputs(cid)))
    assert main(["--case", cid, "--config", str(cfg_path), "--out", str(tmp_path / "runs"), "--run-id", "T"]) == 0
    printed = capsys.readouterr().out
    assert "syn_flood" in printed and f"T-{cid}.md" in printed
    a = json.loads((tmp_path / "runs" / "T" / "assessments" / f"T-{cid}.json").read_text())
    assert a["rerun"] == f"python -m agent.investigate --case {cid} --config {cfg_path}"
    assert load_config(cfg_path).name == "efficient"


def test_main_default_run_id(monkeypatch, tmp_path, make_config, artifacts):
    cid = synthetic_case(artifacts, "syn_flood")
    config = make_config(prefetch=())
    cfg_path = tmp_path / "cfg.json"
    data = json.loads((REPO / "configs" / "efficient.json").read_text())
    data.update(model_path=str(config.model_path), detector_dir=str(config.detector_dir),
                knowledge_path=str(config.knowledge_path), prefetch=[])
    cfg_path.write_text(json.dumps(data))
    monkeypatch.setattr(inv, "load_model", lambda config: ScriptedModel(outputs(cid)))
    main(["--case", cid, "--config", str(cfg_path), "--out", str(tmp_path / "runs")])
    (run,) = (tmp_path / "runs").iterdir()
    assert run.name.startswith("efficient-") and run.name.endswith("Z")


def test_main_rejects_bad_case_id(tmp_path):
    with pytest.raises(SystemExit):
        main(["--case", "../evaluator/labels", "--config", str(REPO / "configs" / "efficient.json")])
