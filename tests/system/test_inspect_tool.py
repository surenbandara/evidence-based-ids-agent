import copy

import pytest

from system.flowdb import COLUMNS
from system.inspect_tool import TrafficInspector
from system.query_tool import FlowQuery
from tests.system.conftest import REFERENCE


@pytest.fixture
def flows(flow_db):
    return FlowQuery(flow_db, query_seconds=2.0).run("1 = 1", 10)["flows"]


def test_each_flow_keeps_its_values_and_gains_meanings_and_a_benign_comparison(flows):
    out = TrafficInspector(REFERENCE).inspect(flows)
    assert [o["flow_id"] for o in out] == [f["flow_id"] for f in flows]
    for o, f in zip(out, flows):
        assert {c: o[c] for c in COLUMNS} == f
        assert list(o) == [*COLUMNS, "conn_state_meaning", "history_meaning", "benign_comparison"]
        assert set(o["benign_comparison"]) == {"numeric_band", "value_share", "unusual"}


def test_benign_comparison_flags_rare_values(flows):
    flow = next(o for o in TrafficInspector(REFERENCE).inspect(flows) if o["flow_id"] == "case-000101")
    bc = flow["benign_comparison"]
    assert bc["numeric_band"]["duration"] == "p1_p5"
    assert bc["value_share"] == {"proto": 0.5, "service": 0.4, "conn_state": 0.0003, "dst_port_range": 0.26,
                                 "history": 0.0}
    assert any(u.startswith("conn_state=REJ") for u in bc["unusual"])
    assert any(u.startswith("history=SrR") for u in bc["unusual"])
    assert not any(u.startswith("proto=") for u in bc["unusual"])
    assert flow["conn_state_meaning"] == "Connection attempt rejected."
    assert flow["history_meaning"] == "S=client SYN; r=server RST; R=client RST"


def test_inspecting_leaves_the_flows_as_they_were(flows):
    before = copy.deepcopy(flows)
    TrafficInspector(REFERENCE).inspect(flows)
    assert flows == before
