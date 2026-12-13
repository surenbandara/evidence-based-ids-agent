"""Select the four classes from network_data and collapse to one row per connection (spec 7.1, 7.2)."""
import sqlite3
from pathlib import Path

import pandas as pd

from detector.config import CLASSES, CONNECTION_COLUMNS, HARD_CASE_POOL, HARD_CASE_SELECTION, SELECTION

HTTP_COLUMNS = ["http_trans_depth", "files_total_bytes", "is_GET_mthd", "http_status_error", "is_file_transfered"]


def _read(con: sqlite3.Connection, where: str) -> pd.DataFrame:
    cols = ", ".join(["uid", *CONNECTION_COLUMNS, *HTTP_COLUMNS])
    return pd.read_sql_query(f"SELECT {cols} FROM network_data WHERE {where}", con)


def load_connections(db_path: Path) -> tuple[pd.DataFrame, dict[str, dict[str, int]]]:
    """Return one row per uid for the selected classes (plus the hard-case pool) and per-group counts."""
    con = sqlite3.connect(f"file:{Path(db_path).resolve()}?mode=ro", uri=True)
    try:
        parts = []
        for cls, where in SELECTION.items():
            parts.append(_read(con, where).assign(cls=cls, pool="main"))
        parts.append(_read(con, HARD_CASE_SELECTION).assign(cls="ftp_bruteforce", pool=HARD_CASE_POOL))
    finally:
        con.close()
    rows = pd.concat([p for p in parts if len(p)] or parts[:1], ignore_index=True)

    counts: dict[str, dict[str, int]] = {}
    for key, part in zip([*SELECTION, HARD_CASE_POOL], parts):
        counts[key] = {"rows": int(len(part)), "connections": int(part["uid"].nunique())}

    by_uid = rows.groupby("uid", sort=False)
    varying = by_uid[CONNECTION_COLUMNS + ["cls", "pool"]].nunique(dropna=False).max(axis=1)
    if (varying > 1).any():
        bad = varying[varying > 1].index[0]
        raise ValueError(f"uid {bad} has inconsistent connection fields")

    conn = by_uid[CONNECTION_COLUMNS + ["cls", "pool"]].first()
    depth = rows["http_trans_depth"].where(rows["http_trans_depth"] != 0)
    conn["http_requests"] = depth.groupby(rows["uid"]).nunique().reindex(conn.index).astype(int)
    conn["any_get"] = by_uid["is_GET_mthd"].max()
    conn["any_http_error"] = by_uid["http_status_error"].max()
    conn["any_file"] = by_uid["is_file_transfered"].max()
    conn["file_bytes_max"] = by_uid["files_total_bytes"].max()
    conn = conn.reset_index()

    conn["_order"] = conn["cls"].map({c: i for i, c in enumerate(CLASSES)})
    conn = conn.sort_values(["_order", "uid"], kind="stable").drop(columns="_order")
    columns = ["uid", "cls", "pool", *CONNECTION_COLUMNS,
               "http_requests", "any_get", "any_http_error", "any_file", "file_bytes_max"]
    return conn[columns].reset_index(drop=True), counts
