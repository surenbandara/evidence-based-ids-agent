"""The running system's flow database: a label-free SQLite file built from the case store.

Tables: flows (one row per flow; the only table the query tool may read), features (the detector's encoded vector
per flow, for later tools) and meta (which pool, how many flows, where they came from).
"""
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from detector.config import CASE_FORBIDDEN
from detector.features import port_range
from detector.io import file_sha256
from system.describe import ip_bytes_per_pkt

# Column -> SQLite type: the case store's observed fields, then three derived ones.
COLUMNS: dict[str, str] = {
    "flow_id": "TEXT PRIMARY KEY", "proto": "TEXT", "service": "TEXT", "duration": "REAL",
    "src_bytes": "REAL", "dst_bytes": "REAL", "missed_bytes": "INTEGER", "src_pkts": "INTEGER", "dst_pkts": "INTEGER",
    "src_ip_bytes": "INTEGER", "dst_ip_bytes": "INTEGER", "conn_state": "TEXT", "history": "TEXT",
    "dst_port": "INTEGER", "http_requests": "INTEGER", "any_get": "INTEGER", "any_http_error": "INTEGER",
    "any_file": "INTEGER", "file_bytes_max": "REAL",
    "src_ip_bytes_per_pkt": "REAL", "dst_ip_bytes_per_pkt": "REAL", "dst_port_range": "TEXT",
}
OBSERVED_COLUMNS = tuple(c for c in COLUMNS if c not in ("flow_id", "src_ip_bytes_per_pkt", "dst_ip_bytes_per_pkt",
                                                         "dst_port_range"))
FORBIDDEN_COLUMNS = frozenset(CASE_FORBIDDEN | {"true_class", "label", "class"})


def _row(case: dict) -> tuple:
    o = case["observed"]
    bad = (set(case) | set(o)) & FORBIDDEN_COLUMNS
    if bad:
        raise ValueError(f"{case['case_id']} carries forbidden fields {sorted(bad)}")
    derived = {"src_ip_bytes_per_pkt": ip_bytes_per_pkt(o["src_ip_bytes"], o["src_pkts"]),
               "dst_ip_bytes_per_pkt": ip_bytes_per_pkt(o["dst_ip_bytes"], o["dst_pkts"]),
               "dst_port_range": port_range(int(o["dst_port"]), str(o["proto"]))}
    return (case["case_id"], *(o[c] for c in OBSERVED_COLUMNS), *derived.values())


def build_flow_db(cases_path: Path, flow_ids: list[str], out_path: Path, meta: dict) -> int:
    """Write the listed flows to out_path (replacing it). Returns the number of flows written."""
    wanted = set(flow_ids)
    cases = {}
    with Path(cases_path).open() as fh:
        for line in fh:
            case = json.loads(line)
            if case["case_id"] in wanted:
                cases[case["case_id"]] = case
    missing = sorted(wanted - set(cases))
    if missing:
        raise ValueError(f"{len(missing)} flow IDs are not in {cases_path}, e.g. {missing[:3]}")
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    con = sqlite3.connect(tmp)
    try:
        con.execute(f"CREATE TABLE flows ({', '.join(f'{c} {t}' for c, t in COLUMNS.items())})")
        con.execute("CREATE TABLE features (flow_id TEXT PRIMARY KEY, vector TEXT)")
        con.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        ordered = [cases[i] for i in sorted(cases)]
        con.executemany(f"INSERT INTO flows VALUES ({', '.join('?' * len(COLUMNS))})", [_row(c) for c in ordered])
        con.executemany("INSERT INTO features VALUES (?, ?)", [(c["case_id"], json.dumps(c["features"]))
                                                               for c in ordered])
        info = {**meta, "n_flows": len(ordered), "cases_sha256": file_sha256(cases_path),
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        con.executemany("INSERT INTO meta VALUES (?, ?)", [(k, str(v)) for k, v in info.items()])
        con.commit()
    finally:
        con.close()
    os.replace(tmp, out_path)
    return len(cases)


def read_meta(db_path: Path) -> dict[str, str]:
    con = sqlite3.connect(f"file:{Path(db_path)}?mode=ro", uri=True)
    try:
        return dict(con.execute("SELECT key, value FROM meta"))
    finally:
        con.close()
