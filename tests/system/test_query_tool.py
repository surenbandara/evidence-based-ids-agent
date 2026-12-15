import json

import pytest

from system.flowdb import COLUMNS
from system.query_tool import FlowQuery, QueryError
from tests.system.conftest import FLOWS, REFERENCE

OBSERVED = {c["case_id"]: c["observed"] for c in FLOWS}


@pytest.fixture
def tool(flow_db):
    return FlowQuery(flow_db, REFERENCE, query_seconds=2.0)


def test_result_is_json_with_a_list_of_flows(tool):
    result = json.loads(json.dumps(tool.run("flow_id = 'case-000101'")))
    assert set(result) == {"where", "matched", "returned", "flows", "reference_note"}
    assert isinstance(result["flows"], list) and result["matched"] == result["returned"] == 1
    flow = result["flows"][0]
    assert list(flow)[:len(COLUMNS)] == list(COLUMNS)
    assert {"conn_state_meaning", "history_meaning", "benign_comparison"} <= set(flow)
    assert set(flow["benign_comparison"]) == {"numeric_band", "value_share", "unusual"}
    assert "1234 benign training connections" in result["reference_note"]


def test_every_flow_carries_its_stored_values(tool):
    flows = tool.run("1 = 1", 10)["flows"]
    assert sorted(f["flow_id"] for f in flows) == sorted(OBSERVED)
    for f in flows:
        assert {k: f[k] for k in OBSERVED[f["flow_id"]]} == OBSERVED[f["flow_id"]]


@pytest.mark.parametrize("where, keep", [
    ("conn_state = 'REJ'", lambda o: o["conn_state"] == "REJ"),
    ("dst_port = 21", lambda o: o["dst_port"] == 21),
    ("proto = 'udp' OR duration > 1", lambda o: o["proto"] == "udp" or o["duration"] > 1),
    ("src_pkts > 6 AND dst_pkts <= 2", lambda o: o["src_pkts"] > 6 and o["dst_pkts"] <= 2),
    ("history = (SELECT history FROM flows WHERE flow_id = 'case-000101')", lambda o: o["history"] == "SrR"),
    ("dst_port_range = 'registered'", lambda o: 1024 <= o["dst_port"] <= 49151 and o["proto"] == "tcp"),
])
def test_filter_returns_exactly_the_matching_flows(tool, where, keep):
    result = tool.run(where, 10)
    assert sorted(f["flow_id"] for f in result["flows"]) == sorted(c for c, o in OBSERVED.items() if keep(o))
    assert result["matched"] == result["returned"]
    assert tool.matching_ids(where) == sorted(c for c, o in OBSERVED.items() if keep(o))


def test_limit_caps_the_list_but_not_the_count(tool):
    result = tool.run("1 = 1", 2)
    assert result["matched"] == len(FLOWS) and result["returned"] == 2 and len(result["flows"]) == 2


def test_benign_comparison_flags_rare_values(tool):
    flow = tool.run("flow_id = 'case-000101'")["flows"][0]
    bc = flow["benign_comparison"]
    assert bc["numeric_band"]["duration"] == "p1_p5"
    assert bc["value_share"] == {"proto": 0.5, "service": 0.4, "conn_state": 0.0003, "dst_port_range": 0.26,
                                 "history": 0.0}
    assert any(u.startswith("conn_state=REJ") for u in bc["unusual"])
    assert any(u.startswith("history=SrR") for u in bc["unusual"])
    assert not any(u.startswith("proto=") for u in bc["unusual"])
    assert flow["conn_state_meaning"] == "Connection attempt rejected."
    assert flow["history_meaning"] == "S=client SYN; r=server RST; R=client RST"


@pytest.mark.parametrize("where", [
    "1=1; DROP TABLE flows",
    "flow_id IN (SELECT name FROM sqlite_master)",
    "flow_id IN (SELECT flow_id FROM features)",
    "flow_id IN (SELECT value FROM meta)",
    "no_such_column = 1",
    "",
    "   ",
    42,
    None,
    "x" * 301,
])
def test_bad_conditions_are_refused(tool, where):
    with pytest.raises(QueryError):
        tool.run(where)
    assert tool.run("1 = 1", 10)["matched"] == len(FLOWS)  # table unchanged


@pytest.mark.parametrize("limit", [0, 11, "5", True, 2.5])
def test_bad_limit_is_refused(tool, limit):
    with pytest.raises(QueryError, match="limit"):
        tool.run("1 = 1", limit)


def test_slow_query_is_stopped(flow_db):
    tool = FlowQuery(flow_db, REFERENCE, query_seconds=0.05)
    joins = ", ".join(f"flows t{i}" for i in range(10))
    with pytest.raises(QueryError, match="longer than"):
        tool.run(f"(SELECT count(*) FROM {joins}) > 0")
    assert tool.run("1 = 1", 10)["matched"] == len(FLOWS)


def test_database_is_opened_read_only(flow_db):
    tool = FlowQuery(flow_db, REFERENCE, query_seconds=2.0)
    with pytest.raises(Exception):
        tool.db.execute("DELETE FROM flows")
