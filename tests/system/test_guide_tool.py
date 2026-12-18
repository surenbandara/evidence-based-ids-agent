import pytest

from system.config import ROOT
from system.flowdb import COLUMNS
from system.guide_tool import GUIDED_TOOLS, GuideError, ToolGuides

GUIDES = ROOT / "src" / "system" / "guides"


def test_every_tool_has_a_guide_that_starts_with_how_to_call_it():
    guides = ToolGuides(GUIDES)
    for tool in GUIDED_TOOLS:
        assert guides.read(tool).startswith(f"{tool}, args {{")


def test_the_query_guide_lists_every_column_of_the_flows_table():
    text = ToolGuides(GUIDES).read("query_flows")
    assert all(column in text for column in COLUMNS)
    assert "There is no label or class column" in text


def test_an_unknown_tool_has_no_guide():
    with pytest.raises(GuideError, match="no guide for 'answer'"):
        ToolGuides(GUIDES).read("answer")


def test_a_missing_guide_file_stops_the_system_at_start(tmp_path):
    with pytest.raises(FileNotFoundError):
        ToolGuides(tmp_path)
