"""The agent's tools and the argument checks the harness runs before any tool (spec 6.2).

Tools are built with fixed paths at start-up; the model only ever supplies a case ID, a class, a number or a query.
"""
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable

import numpy as np

from agent.config import CASE_ID_PATTERN, CLASSES, LOW_MARGIN, TOOL_NAMES
from agent.store import DetectorStore

DETECTOR_NOTE = ("Class scores are uncalibrated random-forest outputs (the mean of per-tree class probabilities). "
                 "They are not the certainty of the final assessment.")


class ToolError(Exception):
    """A tool ran and failed. `injected` marks failures switched on by the configuration (spec 9.2, R3)."""

    def __init__(self, message: str, injected: bool = False) -> None:
        super().__init__(message)
        self.injected = injected


class ArgumentError(ValueError):
    """The requested call is not allowed; the tool is not run."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    required: frozenset[str]
    optional: dict = field(default_factory=dict)      # argument -> default
    func: Callable[[dict], dict] | None = None
    check: Callable[[dict], None] | None = None       # extra per-tool argument checks


def run_detector(store: DetectorStore, case_id: str) -> dict:
    """Live prediction from the stored feature vector; scores keyed through model.classes_ (alphabetical)."""
    proba = store.model.predict_proba(store.features(case_id))[0]
    by_class = dict(zip(store.classes, (float(p) for p in proba)))
    scores = {c: by_class.get(c, 0.0) for c in CLASSES}
    predicted = store.classes[int(np.argmax(proba))]
    runner_up = max((c for c in CLASSES if c != predicted), key=lambda c: (scores[c], -CLASSES.index(c)))
    margin = scores[predicted] - scores[runner_up]
    return {"case_id": case_id, "predicted_class": predicted, "class_scores": scores, "runner_up": runner_up,
            "margin": margin, "low_margin": margin < LOW_MARGIN, "model_id": store.model_id, "note": DETECTOR_NOTE}


class Toolbox:
    def __init__(self, store: DetectorStore, index=None, unavailable: Iterable[str] = ()) -> None:
        self.store = store
        self.index = index
        self.unavailable = frozenset(unavailable)
        specs = {"run_detector": ToolSpec("run_detector", frozenset({"case_id"}),
                                          func=lambda a: run_detector(store, a["case_id"]))}
        self.specs = specs
        self.names: tuple[str, ...] = tuple(n for n in TOOL_NAMES if n in specs)

    @classmethod
    def from_config(cls, config) -> "Toolbox":
        return cls(DetectorStore(config.detector_dir), unavailable=config.unavailable_tools)

    def check(self, name: str, args: dict, case_id: str) -> dict:
        """Return the arguments with defaults filled in, or raise ArgumentError."""
        spec = self.specs.get(name)
        if spec is None:
            raise ArgumentError(f"unknown tool '{name}'; tools are {', '.join(self.names)}")
        if not isinstance(args, dict):
            raise ArgumentError("args must be a JSON object")
        unknown = set(args) - spec.required - set(spec.optional)
        missing = spec.required - set(args)
        if unknown or missing:
            raise ArgumentError(f"{name}: unknown arguments {sorted(unknown)}, missing arguments {sorted(missing)}")
        if "case_id" in spec.required:
            given = args["case_id"]
            if not isinstance(given, str) or not re.match(CASE_ID_PATTERN, given):
                raise ArgumentError(f"case_id must look like case-000123, got {given!r}")
            if given != case_id:
                raise ArgumentError(f"only case {case_id} may be investigated")
            if not self.store.has_case(given):
                raise ArgumentError(f"no case {given}")
        filled = {**spec.optional, **args}
        if spec.check:
            spec.check(filled)
        return filled

    def run(self, name: str, args: dict) -> dict:
        if name in self.unavailable:
            raise ToolError("tool unavailable", injected=True)
        try:
            return self.specs[name].func(args)
        except ToolError:
            raise
        except Exception as exc:  # a tool failure is evidence, never a crash of the investigation
            raise ToolError(f"{type(exc).__name__}: {exc}") from exc
