"""Constants and run configurations for the investigation agent (spec docs/agent-design.md, sections 6.3 and 8)."""
import json
from dataclasses import dataclass, fields
from pathlib import Path

from detector.config import CLASSES

DECISIONS: tuple[str, ...] = CLASSES + ("insufficient_evidence",)
CERTAINTIES: tuple[str, ...] = ("high", "medium", "low")
TOOL_NAMES: tuple[str, ...] = ("run_detector", "inspect_traffic", "explain_prediction", "search_knowledge")
LOW_MARGIN = 0.2   # margin below this sets the detector's low_margin flag
HIGH_MARGIN = 0.5  # high certainty needs at least this margin
CASE_ID_PATTERN = r"^case-\d{6}$"
SHAP_ADDITIVITY_TOL = 1e-5
OBSERVATION_FORMATS = ("full", "compact")
SAMPLING_KEYS = ("temperature", "top_p", "top_k", "min_p", "repeat_penalty")
FORBIDDEN_PATH_PART = "evaluator"  # the agent never reads the evaluator-only folder


@dataclass(frozen=True)
class Budgets:
    max_tool_calls: int
    max_model_calls: int
    max_completion_tokens: int
    max_tokens_per_call: int
    max_tokens_final: int
    wall_seconds: float
    tool_timeout_seconds: float


@dataclass(frozen=True)
class AgentConfig:
    name: str
    model_path: Path
    detector_dir: Path
    knowledge_path: Path
    seed: int
    n_threads: int
    n_ctx: int
    thinking: bool
    sampling: dict
    constrained_output: bool
    prefetch: tuple[str, ...]
    observation_format: str
    budgets: Budgets
    unavailable_tools: tuple[str, ...]
    source_path: Path | None = None


def _exact_keys(data: dict, expected: set[str], where: str) -> None:
    missing, extra = expected - set(data), set(data) - expected
    if missing or extra:
        raise ValueError(f"{where}: missing keys {sorted(missing)}, unknown keys {sorted(extra)}")


def _safe_path(value: str, key: str) -> Path:
    path = Path(value)
    if FORBIDDEN_PATH_PART in path.parts:
        raise ValueError(f"{key} points into an '{FORBIDDEN_PATH_PART}' folder, which the agent may not read")
    return path


def _tools(values: list, key: str) -> tuple[str, ...]:
    unknown = [v for v in values if v not in TOOL_NAMES]
    if unknown:
        raise ValueError(f"{key}: unknown tools {unknown}")
    return tuple(values)


def load_config(path: Path) -> AgentConfig:
    """Read one configs/*.json file; every key is required and no other key is allowed."""
    data = json.loads(Path(path).read_text())
    _exact_keys(data, {f.name for f in fields(AgentConfig)} - {"source_path"}, str(path))
    _exact_keys(data["budgets"], {f.name for f in fields(Budgets)}, f"{path} budgets")
    _exact_keys(data["sampling"], set(SAMPLING_KEYS), f"{path} sampling")
    if data["observation_format"] not in OBSERVATION_FORMATS:
        raise ValueError(f"observation_format must be one of {OBSERVATION_FORMATS}")
    b = data["budgets"]
    return AgentConfig(
        name=str(data["name"]),
        model_path=_safe_path(data["model_path"], "model_path"),
        detector_dir=_safe_path(data["detector_dir"], "detector_dir"),
        knowledge_path=_safe_path(data["knowledge_path"], "knowledge_path"),
        seed=int(data["seed"]), n_threads=int(data["n_threads"]), n_ctx=int(data["n_ctx"]),
        thinking=bool(data["thinking"]),
        sampling={k: data["sampling"][k] for k in SAMPLING_KEYS},
        constrained_output=bool(data["constrained_output"]),
        prefetch=_tools(data["prefetch"], "prefetch"),
        observation_format=data["observation_format"],
        budgets=Budgets(int(b["max_tool_calls"]), int(b["max_model_calls"]), int(b["max_completion_tokens"]),
                        int(b["max_tokens_per_call"]), int(b["max_tokens_final"]), float(b["wall_seconds"]),
                        float(b["tool_timeout_seconds"])),
        unavailable_tools=_tools(data["unavailable_tools"], "unavailable_tools"),
        source_path=Path(path),
    )
