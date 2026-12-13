"""One JSON line per event of an investigation (spec 6.6)."""
import json
from datetime import datetime, timezone
from pathlib import Path

from detector.io import read_jsonl

REQUIRED_KEYS = ("run_id", "investigation_id", "call_id", "step", "type", "caller", "tool", "arguments", "timestamp",
                 "status", "duration_ms", "evidence_id", "result", "tokens")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class TraceWriter:
    def __init__(self, path: Path, run_id: str) -> None:
        self.path, self.run_id = Path(path), run_id
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def event(self, *, investigation_id, call_id, step, type, caller, status, duration_ms, tool=None, arguments=None,
              evidence_id=None, result=None, tokens=None, timestamp=None, **extra) -> dict:
        record = {"run_id": self.run_id, "investigation_id": investigation_id, "call_id": call_id, "step": step,
                  "type": type, "caller": caller, "tool": tool, "arguments": arguments,
                  "timestamp": timestamp or now_iso(), "status": status, "duration_ms": duration_ms,
                  "evidence_id": evidence_id, "result": result, "tokens": tokens, **extra}
        with open(self.path, "a") as f:
            f.write(json.dumps(record, allow_nan=False) + "\n")
            f.flush()
        return record


def read_trace(path: Path) -> list[dict]:
    return read_jsonl(Path(path))
