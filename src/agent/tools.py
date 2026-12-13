"""The agent's tools and the argument checks the harness runs before any tool (spec 6.2).

Tools are built with fixed paths at start-up; the model only ever supplies a case ID, a class, a number or a query.
"""
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable

import numpy as np

from agent.config import CASE_ID_PATTERN, CLASSES, LOW_MARGIN, TOOL_NAMES
from agent.explain import Explainer
from agent.describe import BAND_TEXT, CONN_STATES, decode_history, ip_bytes_per_pkt, percentile_band
from agent.knowledge import BM25Index, load_passages, search_knowledge
from agent.store import DetectorStore
from detector.config import AGENT_FIELDS, REFERENCE_NUMERIC
from detector.features import port_range

# The detector's *_bytes_per_pkt features are IP bytes per packet; the agent sees the clearer names.
_RENAMED = {"src_bytes_per_pkt": "src_ip_bytes_per_pkt", "dst_bytes_per_pkt": "dst_ip_bytes_per_pkt"}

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


def inspect_traffic(store: DetectorStore, case_id: str) -> dict:
    """Observed fields, decoded history and connection state, and how each compares with benign training traffic."""
    observed = {f: store.case(case_id)["observed"][f] for f in AGENT_FIELDS}
    derived = {
        "src_ip_bytes_per_pkt": ip_bytes_per_pkt(observed["src_ip_bytes"], observed["src_pkts"]),
        "dst_ip_bytes_per_pkt": ip_bytes_per_pkt(observed["dst_ip_bytes"], observed["dst_pkts"]),
        "dst_port_range": port_range(int(observed["dst_port"]), str(observed["proto"])),
    }
    ref = store.reference
    numeric = {}
    for name in REFERENCE_NUMERIC:
        key = _RENAMED.get(name, name)
        value = float(derived[key] if key in derived else observed[key])
        band = percentile_band(value, ref["numeric"][name])
        numeric[key] = {"value": value, "band": band, "text": BAND_TEXT[band]}
    categorical = {}
    for name in ("proto", "service", "conn_state", "dst_port_range", "history"):
        value = str(derived[name] if name in derived else observed[name])
        categorical[name] = {"value": value, "benign_share": float(ref["categorical"][name].get(value, 0.0))}
    state = str(observed["conn_state"])
    return {"case_id": case_id, "observed": observed, "derived": derived,
            "history_steps": decode_history(str(observed["history"])),
            "conn_state_meaning": CONN_STATES.get(state, "Unknown connection state."),
            "benign_comparison": {"numeric": numeric, "categorical": categorical},
            "reference_note": f"Compared with {ref['n_connections']} benign training connections."}


def _check_explain(args: dict) -> None:
    if args["class"] is not None and args["class"] not in CLASSES:
        raise ArgumentError(f"class must be one of {', '.join(CLASSES)}")
    _check_top_k(args["top_k"])


def _check_top_k(top_k) -> None:
    if isinstance(top_k, bool) or not isinstance(top_k, int) or not 1 <= top_k <= 8:
        raise ArgumentError("top_k must be a whole number from 1 to 8")


def _check_query(args: dict) -> None:
    query = args["query"]
    if not isinstance(query, str) or not 3 <= len(query) <= 200:
        raise ArgumentError("query must be text of 3 to 200 characters")
    _check_top_k(args["top_k"])


class Toolbox:
    def __init__(self, store: DetectorStore, index=None, unavailable: Iterable[str] = ()) -> None:
        self.store = store
        self.index = index
        self.unavailable = frozenset(unavailable)
        self.explainer = Explainer(store)
        case_only = frozenset({"case_id"})
        specs = {"run_detector": ToolSpec("run_detector", case_only, func=lambda a: run_detector(store, a["case_id"])),
                 "inspect_traffic": ToolSpec("inspect_traffic", case_only,
                                             func=lambda a: inspect_traffic(store, a["case_id"])),
                 "explain_prediction": ToolSpec("explain_prediction", case_only, {"class": None, "top_k": 5},
                                                func=lambda a: self.explainer.explain(a["case_id"], a["class"],
                                                                                      a["top_k"]),
                                                check=_check_explain)}
        if index is not None:
            specs["search_knowledge"] = ToolSpec("search_knowledge", frozenset({"query"}), {"top_k": 3},
                                                 func=lambda a: search_knowledge(index, a["query"], a["top_k"]),
                                                 check=_check_query)
        self.specs = specs
        self.names: tuple[str, ...] = tuple(n for n in TOOL_NAMES if n in specs)

    @classmethod
    def from_config(cls, config) -> "Toolbox":
        return cls(DetectorStore(config.detector_dir), BM25Index(load_passages(config.knowledge_path)),
                   unavailable=config.unavailable_tools)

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
