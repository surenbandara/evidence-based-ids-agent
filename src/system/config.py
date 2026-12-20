"""The running system's settings: configs/system.json. Every key is required; paths are relative to the repo root."""
import json
from dataclasses import dataclass, fields
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_PATH_PART = "evaluator"  # the running system never reads the evaluator-only folder (labels)
REPLY_FORMATS = ("thought", "plan")  # agent.REPLY_FIELDS has one entry for each
SAMPLING_KEYS = ("temperature", "top_p", "top_k", "min_p", "repeat_penalty")
_PATH_KEYS = ("model_path", "db_path", "benign_reference_path", "detector_dir", "knowledge_path", "prompt_path",
              "guides_dir", "trace_dir", "investigations_dir")


@dataclass(frozen=True)
class SystemConfig:
    model_path: Path
    db_path: Path
    benign_reference_path: Path
    detector_dir: Path       # the random forest: model.joblib, model.json, feature_spec.json
    knowledge_path: Path     # the security passages retrieve_knowledge searches (knowledge/passages.jsonl)
    prompt_path: Path
    guides_dir: Path         # one guide per tool (<tool>.txt), sent when the model calls tool_guide
    trace_dir: Path          # the session logs: every record of every question
    investigations_dir: Path  # one folder per investigation: response, validation, report, trace, hardware
    seed: int
    n_threads: int
    n_ctx: int
    thinking: bool
    sampling: dict
    max_model_calls: int     # per question
    max_tokens: int          # per model call
    max_seconds: float       # per question: past it, the model's next call may only answer
    default_limit: int       # flows returned when the model gives no limit
    query_seconds: float     # a query running longer is stopped
    reply_format: str        # what the model writes before each action: "thought" (one line) or "plan" (experiment)
    guide_first: bool        # a tool is offered to the model only after it read that tool's guide
    compact_at: float | None  # compact the conversation once the context is fuller than this share (0-1); None: never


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
    if data["reply_format"] not in REPLY_FORMATS:
        raise ValueError(f"{path}: reply_format must be one of {REPLY_FORMATS}")
    c = data["compact_at"]
    if c is not None and (isinstance(c, bool) or not isinstance(c, (int, float)) or not 0 < c < 1):
        raise ValueError(f"{path}: compact_at must be null or a share of the context between 0 and 1")
    paths = {key: Path(root) / data[key] for key in _PATH_KEYS}
    return SystemConfig(**paths, seed=int(data["seed"]), n_threads=int(data["n_threads"]), n_ctx=int(data["n_ctx"]),
                        thinking=bool(data["thinking"]), sampling={k: data["sampling"][k] for k in SAMPLING_KEYS},
                        max_model_calls=int(data["max_model_calls"]), max_tokens=int(data["max_tokens"]),
                        max_seconds=float(data["max_seconds"]), default_limit=int(data["default_limit"]),
                        query_seconds=float(data["query_seconds"]), reply_format=data["reply_format"],
                        guide_first=bool(data["guide_first"]), compact_at=None if c is None else float(c))
