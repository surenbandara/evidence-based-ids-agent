"""The five tools the agent can call, and their guides, built once from the config."""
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

    @classmethod
    def from_config(cls, cfg) -> "Tools":
        detector = Detector(cfg.detector_dir)
        return cls(flows=FlowQuery(cfg.db_path, cfg.query_seconds),
                   inspector=TrafficInspector(json.loads(cfg.benign_reference_path.read_text())),
                   detector=detector, explainer=TreeShap(detector), knowledge=KnowledgeBase(cfg.knowledge_path),
                   guides=ToolGuides(cfg.guides_dir))
