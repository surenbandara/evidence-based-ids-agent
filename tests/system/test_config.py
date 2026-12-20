import json

import pytest

from system.config import load_config
from tests.system.conftest import REPO

VALID = {
    "model_path": "models/qwen3-1.7b/Qwen3-1.7B-Q8_0.gguf",
    "db_path": "system_db/flows.sqlite",
    "benign_reference_path": "models/detector/benign_reference.json",
    "detector_dir": "models/detector",
    "knowledge_path": "knowledge/passages.jsonl",
    "prompt_path": "src/system/prompt.txt",
    "guides_dir": "src/system/guides",
    "trace_dir": "runs/chat",
    "investigations_dir": "runs/investigations",
    "seed": 42, "n_threads": 6, "n_ctx": 8192, "thinking": False,
    "sampling": {"temperature": 0.7, "top_p": 0.8, "top_k": 20, "min_p": 0.0, "repeat_penalty": 1.0},
    "max_model_calls": 6, "max_tokens": 400, "max_seconds": 300.0, "default_limit": 5, "query_seconds": 2.0,
    "reply_format": "thought", "guide_first": False, "compact_at": None,
}


def _write(tmp_path, data):
    path = tmp_path / "c.json"
    path.write_text(json.dumps(data))
    return path


def test_paths_are_resolved_against_the_repo_root(tmp_path):
    cfg = load_config(_write(tmp_path, VALID), root=tmp_path)
    assert cfg.db_path == tmp_path / "system_db/flows.sqlite" and cfg.max_model_calls == 6
    assert cfg.guides_dir == tmp_path / "src/system/guides" and cfg.max_seconds == 300.0
    assert cfg.investigations_dir == tmp_path / "runs/investigations"
    assert cfg.sampling["top_k"] == 20 and cfg.thinking is False


@pytest.mark.parametrize("change", [{"extra": 1}, {"seed": None}])
def test_missing_or_unknown_keys_are_refused(tmp_path, change):
    data = {k: v for k, v in {**VALID, **change}.items() if v is not None}
    with pytest.raises(ValueError, match="keys"):
        load_config(_write(tmp_path, data), root=tmp_path)


@pytest.mark.parametrize("key", ["db_path", "benign_reference_path", "model_path", "detector_dir", "knowledge_path"])
def test_paths_into_the_evaluator_folder_are_refused(tmp_path, key):
    with pytest.raises(ValueError, match="evaluator"):
        load_config(_write(tmp_path, {**VALID, key: "artifacts/evaluator/labels.jsonl"}), root=tmp_path)


def test_the_reply_format_is_loaded_and_checked(tmp_path):
    assert load_config(_write(tmp_path, {**VALID, "reply_format": "plan"}), root=tmp_path).reply_format == "plan"
    with pytest.raises(ValueError, match="reply_format"):
        load_config(_write(tmp_path, {**VALID, "reply_format": "essay"}), root=tmp_path)


def test_guide_first_is_loaded(tmp_path):
    assert load_config(_write(tmp_path, {**VALID, "guide_first": True}), root=tmp_path).guide_first is True


@pytest.mark.parametrize("value, expected", [(None, None), (0.75, 0.75)])
def test_compact_at_is_off_or_a_share_of_the_context(tmp_path, value, expected):
    assert load_config(_write(tmp_path, {**VALID, "compact_at": value}), root=tmp_path).compact_at == expected


@pytest.mark.parametrize("value", [0, 1, 1.5, -0.2, "0.5"])
def test_compact_at_outside_0_to_1_is_refused(tmp_path, value):
    with pytest.raises(ValueError, match="compact_at"):
        load_config(_write(tmp_path, {**VALID, "compact_at": value}), root=tmp_path)


def test_the_repo_config_compacts_at_three_quarters_of_the_context():
    assert load_config(REPO / "configs" / "system.json").compact_at == 0.75


def test_the_repo_config_loads():
    cfg = load_config(REPO / "configs" / "system.json")
    assert cfg.db_path == REPO / "system_db" / "flows.sqlite"
    assert cfg.benign_reference_path == REPO / "models" / "detector" / "benign_reference.json"
    assert cfg.detector_dir == REPO / "models" / "detector"
