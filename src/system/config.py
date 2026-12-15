"""The running system's settings: configs/system.json. Every key is required; paths are relative to the repo root."""
import json
from dataclasses import dataclass, fields
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_PATH_PART = "evaluator"  # the running system never reads the evaluator-only folder (labels)
SAMPLING_KEYS = ("temperature", "top_p", "top_k", "min_p", "repeat_penalty")
_PATH_KEYS = ("model_path", "db_path", "benign_reference_path", "detector_dir", "prompt_path", "trace_dir")


@dataclass(frozen=True)
class SystemConfig:
    model_path: Path
    db_path: Path
    benign_reference_path: Path
    detector_dir: Path       # the random forest: model.joblib, model.json, feature_spec.json
    prompt_path: Path
    trace_dir: Path
    seed: int
    n_threads: int
    n_ctx: int
    thinking: bool
    sampling: dict
    max_model_calls: int     # per question
    max_tokens: int          # per model call
    default_limit: int       # flows returned when the model gives no limit
    query_seconds: float     # a query running longer is stopped


def load_config(path: Path, root: Path = ROOT) -> SystemConfig:
    data = json.loads(Path(path).read_text())
    expected = {f.name for f in fields(SystemConfig)}
    missing, extra = expected - set(data), set(data) - expected
    if missing or extra:
        raise ValueError(f"{path}: missing keys {sorted(missing)}, unknown keys {sorted(extra)}")
    if set(data["sampling"]) != set(SAMPLING_KEYS):
        raise ValueError(f"{path}: sampling keys must be exactly {SAMPLING_KEYS}")
    for key in _PATH_KEYS:
        if FORBIDDEN_PATH_PART in Path(data[key]).parts:
            raise ValueError(f"{key} points into an '{FORBIDDEN_PATH_PART}' folder, which the system may not read")
    paths = {key: Path(root) / data[key] for key in _PATH_KEYS}
    return SystemConfig(**paths, seed=int(data["seed"]), n_threads=int(data["n_threads"]), n_ctx=int(data["n_ctx"]),
                        thinking=bool(data["thinking"]), sampling={k: data["sampling"][k] for k in SAMPLING_KEYS},
                        max_model_calls=int(data["max_model_calls"]), max_tokens=int(data["max_tokens"]),
                        default_limit=int(data["default_limit"]), query_seconds=float(data["query_seconds"]))
