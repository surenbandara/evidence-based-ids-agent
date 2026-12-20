import json

import pytest

from system.flowdb import COLUMNS
from system.query_tool import FlowQuery, QueryError
from tests.system.conftest import FLOWS

OBSERVED = {c["case_id"]: c["observed"] for c in FLOWS}


@pytest.fixture
def tool(flow_db):
    return FlowQuery(flow_db, query_seconds=2.0)


def test_result_is_json_with_a_list_of_flows_holding_only_their_columns(tool):
    result = json.loads(json.dumps(tool.run("flow_id = 'case-000101'")))
    assert set(result) == {"where", "matched", "returned", "flows", "offset", "next_offset"}
    assert isinstance(result["flows"], list) and result["matched"] == result["returned"] == 1
    assert list(result["flows"][0]) == list(COLUMNS)  # meanings and the benign comparison are inspect_traffic's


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


@pytest.mark.parametrize("where", [
    "1=1; DROP TABLE flows",
    "flow_id IN (SELECT name FROM sqlite_master)",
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
    tool = FlowQuery(flow_db, query_seconds=0.05)
    joins = ", ".join(f"flows t{i}" for i in range(10))
    with pytest.raises(QueryError, match="longer than"):
        tool.run(f"(SELECT count(*) FROM {joins}) > 0")
    assert tool.run("1 = 1", 10)["matched"] == len(FLOWS)


def test_database_is_opened_read_only(flow_db):
    tool = FlowQuery(flow_db, query_seconds=2.0)
    with pytest.raises(Exception):
        tool.db.execute("DELETE FROM flows")


@pytest.mark.parametrize("where, offset, matched", [("conn_state = 'REJ'", 2, 2), ("proto = 1", 1, 0),
                                                     ("1 = 1", 50, 6)])
def test_paging_past_the_last_match_is_refused(tool, where, offset, matched):
    """A query with no further page must not look like a new search: the model paged an empty query 18 times."""
    with pytest.raises(QueryError, match=f"only {matched} flows match this condition"):
        tool.run(where, 1, offset)


def test_an_empty_first_page_is_a_normal_result(tool):
    assert tool.run("conn_state = 'NOPE'", 1, 0)["matched"] == 0


@pytest.mark.parametrize("where", ["*", "WHERE 1=1", "SELECT * FROM flows"])
def test_a_sql_error_says_what_where_takes(tool, where):
    """Q01: the model wrote where '*', then 'WHERE 1=1' twice, and the bare SQLite error never said how to fix it."""
    with pytest.raises(QueryError, match=r"^SQL error: .*where takes only the condition that comes after WHERE: "
                                         r"no SELECT, no WHERE keyword, no '\*'"):
        tool.run(where)


def test_an_unquoted_text_value_gets_a_quoting_hint(flow_db):
    """Dev check 4: the model wrote flow_id=case-000003 three times; SQLite read it as case minus 000003 and the
    error never said that text needs quotes."""
    q = FlowQuery(flow_db, 2.0)
    with pytest.raises(QueryError, match=r"flow_id is text: write flow_id = 'case-000101'"):
        q.run("flow_id=case-000101")
    with pytest.raises(QueryError, match=r"service is text: write service = 'ftp'"):
        q.run("service = ftp")
