import json
from dataclasses import fields
from pathlib import Path

import pytest

from agent.config import load_config
from tests.agent.conftest import REPO

CONFIGS = REPO / "configs"


def _write(tmp_path, **changes) -> Path:
    data = json.loads((CONFIGS / "efficient.json").read_text())
    data.update(changes)
    path = tmp_path / "c.json"
    path.write_text(json.dumps(data))
    return path


def test_three_configs_load():
    names = {load_config(p).name for p in CONFIGS.glob("*.json")}
    assert names == {"baseline", "efficient", "efficient_no_classifier"}


def test_budgets_match_spec():
    b = load_config(CONFIGS / "baseline.json").budgets
    e = load_config(CONFIGS / "efficient.json").budgets
    assert (b.max_tool_calls, b.max_model_calls, b.max_completion_tokens, b.max_tokens_per_call, b.max_tokens_final,
            b.wall_seconds, b.tool_timeout_seconds) == (8, 12, 8000, 1536, 1536, 900, 10)
    assert (e.max_tool_calls, e.max_model_calls, e.max_completion_tokens, e.max_tokens_per_call, e.max_tokens_final,
            e.wall_seconds, e.tool_timeout_seconds) == (6, 8, 2500, 512, 768, 240, 10)


def _differing(a, b) -> set[str]:
    return {f.name for f in fields(a) if getattr(a, f.name) != getattr(b, f.name)}


def test_baseline_and_efficient_differ_only_in_compared_settings():
    diff = _differing(load_config(CONFIGS / "baseline.json"), load_config(CONFIGS / "efficient.json"))
    assert diff <= {"name", "thinking", "sampling", "constrained_output", "prefetch", "observation_format",
                    "budgets", "source_path"}


def test_no_classifier_config_differs_only_in_name_and_unavailable_tools():
    e = load_config(CONFIGS / "efficient.json")
    n = load_config(CONFIGS / "efficient_no_classifier.json")
    assert _differing(e, n) == {"name", "unavailable_tools", "source_path"}
    assert n.unavailable_tools == ("run_detector", "explain_prediction")


def test_sampling_values():
    b = load_config(CONFIGS / "baseline.json")
    e = load_config(CONFIGS / "efficient.json")
    assert b.sampling == {"temperature": 0.6, "top_p": 0.95, "top_k": 20, "min_p": 0.0, "repeat_penalty": 1.0}
    assert e.sampling == {"temperature": 0.7, "top_p": 0.8, "top_k": 20, "min_p": 0.0, "repeat_penalty": 1.0}
    assert e.prefetch == ("run_detector", "inspect_traffic") and b.prefetch == ()
    assert (b.thinking, e.thinking) == (True, False)
    assert (b.constrained_output, e.constrained_output) == (False, True)
    assert (b.observation_format, e.observation_format) == ("full", "compact")
    assert (b.seed, b.n_threads, b.n_ctx) == (42, 6, 8192)


def test_refuses_evaluator_paths(tmp_path):
    with pytest.raises(ValueError, match="evaluator"):
        load_config(_write(tmp_path, detector_dir="artifacts/evaluator"))
    with pytest.raises(ValueError, match="evaluator"):
        load_config(_write(tmp_path, knowledge_path="artifacts/evaluator/labels.txt"))


def test_refuses_unknown_keys_and_tools(tmp_path):
    with pytest.raises(ValueError):
        load_config(_write(tmp_path, extra=1))
    with pytest.raises(ValueError):
        load_config(_write(tmp_path, unavailable_tools=["x"]))
    with pytest.raises(ValueError):
        load_config(_write(tmp_path, observation_format="verbose"))
    data = json.loads((CONFIGS / "efficient.json").read_text())
    del data["seed"]
    (tmp_path / "m.json").write_text(json.dumps(data))
    with pytest.raises(ValueError):
        load_config(tmp_path / "m.json")


def test_agent_package_never_reads_labels():
    root = Path(__file__).parents[2] / "src" / "agent"
    for path in root.glob("*.py"):
        text = path.read_text()
        assert "labels.jsonl" not in text and "true_class" not in text and "eval/cases" not in text, path


def test_make_config_points_at_synthetic_build(make_config):
    config = make_config(prefetch=(), budgets={"max_tool_calls": 2})
    assert (config.detector_dir / "cases.jsonl").exists() and config.knowledge_path.exists()
    assert config.prefetch == () and config.budgets.max_tool_calls == 2 and config.budgets.max_model_calls == 8
