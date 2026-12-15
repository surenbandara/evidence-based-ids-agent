"""query_flows: the model passes a SQL WHERE condition over the `flows` table; the tool returns how many flows match
and a JSON list of up to `limit` of them, each with its fields and how they compare with benign training traffic.

The database is opened read-only and an authorizer allows nothing but reading the `flows` table, so the model cannot
change data or read the features or meta tables. A query running longer than query_seconds is stopped.
"""
import sqlite3
import time
from pathlib import Path

from system.describe import BAND_TEXT, CONN_STATES, decode_history, percentile_band
from system.flowdb import COLUMNS

MAX_WHERE_CHARS = 300
MAX_LIMIT = 10
TYPICAL_BANDS = ("p5_p25", "p25_p75", "p75_p95")
RARE_SHARE = 0.01  # a value seen in under 1% of benign training flows counts as unusual
CATEGORICAL = ("proto", "service", "conn_state", "dst_port_range", "history")
# benign_reference.json names -> flow columns (the detector's *_bytes_per_pkt are IP bytes per packet)
NUMERIC = {"duration": "duration", "src_bytes": "src_bytes", "dst_bytes": "dst_bytes", "missed_bytes": "missed_bytes",
           "src_pkts": "src_pkts", "dst_pkts": "dst_pkts", "src_ip_bytes": "src_ip_bytes",
           "dst_ip_bytes": "dst_ip_bytes", "src_bytes_per_pkt": "src_ip_bytes_per_pkt",
           "dst_bytes_per_pkt": "dst_ip_bytes_per_pkt", "http_requests": "http_requests",
           "file_bytes_max": "file_bytes_max"}

TOOL_NAME = "query_flows"


class QueryError(ValueError):
    """The condition was refused or SQLite could not run it; the message goes back to the model."""


def _authorize(action, arg1, arg2, dbname, source):
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and arg1 == "flows":
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


class FlowQuery:
    def __init__(self, db_path: Path, reference: dict, query_seconds: float) -> None:
        if not Path(db_path).is_file():
            raise FileNotFoundError(f"no flow database at {db_path}; run ./generate_dataset.sh first")
        self.db = sqlite3.connect(f"file:{Path(db_path)}?mode=ro", uri=True, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.set_authorizer(_authorize)
        self.reference = reference
        self.query_seconds = query_seconds

    def _ids(self, where) -> list[str]:
        if not isinstance(where, str) or not where.strip():
            raise QueryError("where must be a non-empty SQL condition, e.g. flow_id = 'case-001773'")
        if len(where) > MAX_WHERE_CHARS:
            raise QueryError(f"where is longer than {MAX_WHERE_CHARS} characters")
        if ";" in where:
            raise QueryError("where must be one condition, without ';'")
        deadline = time.monotonic() + self.query_seconds
        self.db.set_progress_handler(lambda: time.monotonic() > deadline, 1000)
        try:
            return [r[0] for r in self.db.execute(f"SELECT flow_id FROM flows WHERE ({where}) ORDER BY flow_id")]
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc):
                raise QueryError(f"the query ran longer than {self.query_seconds:g} s and was stopped") from exc
            raise QueryError(f"SQL error: {exc}") from exc
        except sqlite3.Error as exc:
            raise QueryError(f"SQL error: {exc}") from exc
        finally:
            self.db.set_progress_handler(None, 0)

    def matching_ids(self, where: str) -> list[str]:
        """Every matching flow ID (for checks and tests; the model gets run())."""
        return self._ids(where)

    def run(self, where, limit=5) -> dict:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
            raise QueryError(f"limit must be a whole number from 1 to {MAX_LIMIT}")
        ids = self._ids(where)
        shown = ids[:limit]
        rows = {}
        if shown:
            marks = ", ".join("?" * len(shown))
            rows = {r["flow_id"]: dict(r) for r in self.db.execute(f"SELECT * FROM flows WHERE flow_id IN ({marks})",
                                                                     shown)}
        return {"where": where, "matched": len(ids), "returned": len(shown),
                "flows": [self.record(rows[i]) for i in shown],
                "reference_note": f"benign_comparison uses {self.reference['n_connections']} benign training "
                                  "connections"}

    def record(self, row: dict) -> dict:
        """One flow as the model sees it: its columns, plain meanings and the benign comparison."""
        ref = self.reference
        bands = {col: percentile_band(float(row[col]), ref["numeric"][name]) for name, col in NUMERIC.items()}
        shares = {col: round(float(ref["categorical"][col].get(str(row[col]), 0.0)), 4) for col in CATEGORICAL}
        unusual = [f"{col}={float(row[col]):g} is {BAND_TEXT[b]}" for col, b in bands.items() if b not in TYPICAL_BANDS]
        unusual += [f"{col}={row[col]} is seen in {s:.2%} of benign flows" for col, s in shares.items()
                    if s < RARE_SHARE]
        steps = decode_history(str(row["history"]))
        return {**{c: row[c] for c in COLUMNS},
                "conn_state_meaning": CONN_STATES.get(str(row["conn_state"]), "Unknown connection state."),
                "history_meaning": "; ".join(f"{s['letter']}={s['side'] or '?'} {s['event']}" for s in steps)
                                   or "no packets recorded",
                "benign_comparison": {"numeric_band": bands, "value_share": shares, "unusual": unusual}}
