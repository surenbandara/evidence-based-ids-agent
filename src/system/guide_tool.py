"""tool_guide: the full guide to one tool, for the model to read when it needs it.

The system prompt introduces each tool in a line or two. How to write its arguments well and how to read every field
of its result are in src/system/guides/<tool>.txt; the model asks for one with tool_guide when it is unsure.
"""
from pathlib import Path

from system.detector_tool import TOOL_NAME as DETECTOR
from system.explain_tool import TOOL_NAME as EXPLAIN
from system.inspect_tool import TOOL_NAME as INSPECT
from system.knowledge_tool import TOOL_NAME as KNOWLEDGE
from system.query_tool import TOOL_NAME as QUERY
from system.scratchpad import TOOL_NAME as READ

TOOL_NAME = "tool_guide"
GUIDED_TOOLS = (QUERY, INSPECT, DETECTOR, EXPLAIN, KNOWLEDGE, READ)


class GuideError(ValueError):
    """Asked for a tool that has no guide; the message goes back to the model."""


class ToolGuides:
    def __init__(self, guides_dir: Path) -> None:
        self.texts = {tool: (Path(guides_dir) / f"{tool}.txt").read_text().strip() for tool in GUIDED_TOOLS}

    def read(self, tool) -> str:
        if tool not in self.texts:
            raise GuideError(f"no guide for {tool!r}; there are guides for {', '.join(GUIDED_TOOLS)}")
        return self.texts[tool]
