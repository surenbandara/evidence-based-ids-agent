"""The five tools the agent can call, and their guides, built once from the config."""
import dataclasses
import json
from dataclasses import dataclass

from system.detector_tool import Detector
from system.explain_tool import TreeShap
from system.guide_tool import ToolGuides
from system.inspect_tool import TrafficInspector
from system.knowledge_tool import KnowledgeBase
from system.query_tool import FlowQuery


@dataclass
class Tools:
    flows: FlowQuery               # query_flows
    inspector: TrafficInspector    # inspect_traffic
    detector: Detector             # run_detector
    explainer: TreeShap            # explain_prediction
    knowledge: KnowledgeBase       # retrieve_knowledge
    guides: ToolGuides             # tool_guide: the full guide to each of the five

    def with_diagnostic(self, name: str | None) -> "Tools":
        """The tools for a diagnostic run (DIAGNOSTICS), or these tools unchanged for a standard one."""
        if name is None:
            return self
        if name not in DIAGNOSTICS:
            raise ValueError(f"unknown diagnostic {name!r}; there are {', '.join(DIAGNOSTICS)}")
        return dataclasses.replace(self, knowledge=NoPassages(self.knowledge))

    @classmethod
    def from_config(cls, cfg) -> "Tools":
        detector = Detector(cfg.detector_dir)
        return cls(flows=FlowQuery(cfg.db_path, cfg.query_seconds),
                   inspector=TrafficInspector(json.loads(cfg.benign_reference_path.read_text())),
                   detector=detector, explainer=TreeShap(detector), knowledge=KnowledgeBase(cfg.knowledge_path),
                   guides=ToolGuides(cfg.guides_dir))


# Part 4.1's controlled evidence-removal experiment, run apart from the standard investigations.
DIAGNOSTICS = {"no-knowledge": "evidence removal: retrieve_knowledge returns no passages"}


class NoPassages:
    """The knowledge search for the no-knowledge diagnostic: it runs and succeeds, but finds nothing."""

    def __init__(self, knowledge: KnowledgeBase) -> None:
        self.passages = knowledge.passages  # still loaded, so the startup line reads the same

    def search(self, keywords) -> list:
        return []
