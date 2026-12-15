import json
import sqlite3

import pytest

from system.flowdb import COLUMNS, FORBIDDEN_COLUMNS, build_flow_db, read_meta
from tests.system.conftest import FLOWS


def _rows(path, sql):
    con = sqlite3.connect(path)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def test_only_the_listed_flows_are_written(flow_db):
    ids = [r[0] for r in _rows(flow_db, "SELECT flow_id FROM flows ORDER BY flow_id")]
    assert ids == sorted(c["case_id"] for c in FLOWS)


def test_flow_rows_carry_the_case_values_and_derived_fields(flow_db):
    con = sqlite3.connect(flow_db)
    con.row_factory = sqlite3.Row
    row = dict(con.execute("SELECT * FROM flows WHERE flow_id = 'case-000101'").fetchone())
    con.close()
    assert list(row) == list(COLUMNS)
    observed = FLOWS[0]["observed"]
    assert {k: row[k] for k in observed} == observed
    assert row["src_ip_bytes_per_pkt"] == pytest.approx(308 / 7) and row["dst_ip_bytes_per_pkt"] == 40.0
    assert row["dst_port_range"] == "registered"


def test_icmp_flow_has_no_port_range(flow_db):
    assert _rows(flow_db, "SELECT dst_port_range FROM flows WHERE flow_id = 'case-000106'") == [("not_applicable",)]


def test_feature_vectors_are_kept_for_later_tools(flow_db):
    rows = dict(_rows(flow_db, "SELECT flow_id, vector FROM features"))
    assert json.loads(rows["case-000103"]) == FLOWS[2]["features"]


def test_meta_records_pool_count_and_source(flow_db):
    meta = read_meta(flow_db)
    assert meta["pool"] == "dev" and meta["n_flows"] == str(len(FLOWS))
    assert len(meta["cases_sha256"]) == 64 and meta["created_at"]


def test_no_label_or_ip_column_anywhere(flow_db):
    tables = [r[0] for r in _rows(flow_db, "SELECT name FROM sqlite_master WHERE type = 'table'")]
    columns = {c[1] for t in tables for c in _rows(flow_db, f"PRAGMA table_info({t})")}
    assert not columns & FORBIDDEN_COLUMNS
    assert {"cls", "true_class", "pool", "src_ip", "dst_ip", "attack_type"} <= FORBIDDEN_COLUMNS


def test_unknown_flow_id_stops_the_build(tmp_path, cases_file):
    with pytest.raises(ValueError, match="case-777777"):
        build_flow_db(cases_file, ["case-000101", "case-777777"], tmp_path / "x.sqlite", {"pool": "dev"})


def test_case_with_a_forbidden_field_stops_the_build(tmp_path):
    bad = dict(FLOWS[0], observed={**FLOWS[0]["observed"], "src_ip": "10.0.0.1"})
    path = tmp_path / "cases.jsonl"
    path.write_text(json.dumps(bad) + "\n")
    with pytest.raises(ValueError, match="src_ip"):
        build_flow_db(path, ["case-000101"], tmp_path / "x.sqlite", {"pool": "dev"})


def test_rebuild_replaces_the_database(tmp_path, cases_file):
    out = tmp_path / "flows.sqlite"
    build_flow_db(cases_file, ["case-000101", "case-000102"], out, {"pool": "dev"})
    build_flow_db(cases_file, ["case-000103"], out, {"pool": "test"})
    assert _rows(out, "SELECT flow_id FROM flows") == [("case-000103",)] and read_meta(out)["pool"] == "test"
