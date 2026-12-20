"""query_flows: the model passes a SQL WHERE condition over the `flows` table; the tool returns how many flows match
and up to `limit` of them, each with its columns only (inspect_traffic adds meanings and the benign comparison).

The database is opened read-only and an authorizer allows nothing but reading the `flows` table, so the model cannot
change data or read the meta table. A query running longer than query_seconds is stopped.
"""
import re
import sqlite3
import time
from pathlib import Path

from system.flowdb import COLUMNS

MAX_WHERE_CHARS = 300
MAX_LIMIT = 10

TOOL_NAME = "query_flows"

# Added to every SQL error: in Q01 the model wrote where "*", then "WHERE 1=1" twice, and the bare SQLite error
# ("near "WHERE": syntax error") never said what was wrong.
WHERE_HELP = ("where takes only the condition that comes after WHERE: no SELECT, no WHERE keyword, no '*'; "
              "use the flows columns listed in the system prompt")


# Dev check 4: the model wrote flow_id=case-000003 three times; SQLite read it as case minus 000003, and the error
# never said that a text value needs quotes.
_COMPARED = re.compile(r"\b([a-z_]+)\s*(!=|<>|=|\blike\b)\s*([a-z][\w.\-]*)", re.IGNORECASE)
_SQL_WORDS = {"null", "true", "false", "not"}


def _quoting_hint(where: str) -> str:
    """' <column> is text: write <column> = '<value>'.' for the first column compared with a bare word, else ''."""
    text = {c for c, kind in COLUMNS.items() if kind.startswith("TEXT")}
    for column, op, value in _COMPARED.findall(where):
        if column.lower() in text and value.lower() not in COLUMNS and value.lower() not in _SQL_WORDS:
            return f" {column} is text: write {column} {op} '{value}'."
    return ""


class QueryError(ValueError):
    """The condition was refused or SQLite could not run it; the message goes back to the model."""


def _authorize(action, arg1, arg2, dbname, source):
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and arg1 == "flows":
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


class FlowQuery:
    def __init__(self, db_path: Path, query_seconds: float) -> None:
        if not Path(db_path).is_file():
            raise FileNotFoundError(f"no flow database at {db_path}; run ./generate_dataset.sh first")
        self.db = sqlite3.connect(f"file:{Path(db_path)}?mode=ro", uri=True, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.set_authorizer(_authorize)
        self.query_seconds = query_seconds

    def _ids(self, where) -> list[str]:
        if not isinstance(where, str) or not where.strip():
            raise QueryError("where must be a non-empty SQL condition, e.g. 1 = 1")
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
            raise QueryError(f"SQL error: {exc}.{_quoting_hint(where)} {WHERE_HELP}") from exc
        except sqlite3.Error as exc:
            raise QueryError(f"SQL error: {exc}.{_quoting_hint(where)} {WHERE_HELP}") from exc
        finally:
            self.db.set_progress_handler(None, 0)

    def matching_ids(self, where: str) -> list[str]:
        """Every matching flow ID (for checks and tests; the model gets run())."""
        return self._ids(where)

    def run(self, where, limit=5, offset=0) -> dict:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
            raise QueryError(f"limit must be a whole number from 1 to {MAX_LIMIT}")
        if type(offset) is not int or offset < 0:
            raise QueryError("offset must be a nonnegative integer")
        ids = self._ids(where)
        if offset > 0 and offset >= len(ids):  # no page there: paging on would only repeat the same search
            raise QueryError(f"offset {offset} is past the end: only {len(ids)} flows match this condition, so there "
                             "is no page there. Use next_offset from the last result; null means no more pages. "
                             "Change the condition or answer.")
        shown = ids[offset:offset + limit]
        rows = {}
        if shown:
            marks = ", ".join("?" * len(shown))
            rows = {r["flow_id"]: dict(r) for r in self.db.execute(f"SELECT * FROM flows WHERE flow_id IN ({marks})",
                                                                     shown)}
        return {"where": where, "matched": len(ids), "returned": len(shown), "offset": offset,
                "next_offset": offset + len(shown) if offset + len(shown) < len(ids) else None,
                "flows": [{c: rows[i][c] for c in COLUMNS} for i in shown]}
