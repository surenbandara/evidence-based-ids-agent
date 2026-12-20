"""The scratchpad: tool results kept under their event ID for the rest of the chat session, in memory only.

- query_flows: the flows it saved. The model receives the event ID and saved flow IDs, not feature values.
- run_detector: its predictions, and the event ID of the query whose flows it ran on.

A tool that works on earlier results (inspect_traffic, run_detector, explain_prediction) gets event IDs from the
model, not the data itself: the harness looks the entries up here, so the model never has to copy flow values and
cannot change them.
"""
import copy
import re

TOOL_NAME = "read_scratchpad"
MAX_READ = 10

EVENT_ID = re.compile(r"^EV-\d{4}$")


class ScratchpadError(ValueError):
    """The model pointed at an entry that does not exist or cannot be used; the message goes back to it."""


class Scratchpad:
    def __init__(self) -> None:
        self._entries: dict[str, tuple[str, list[dict], str | None]] = {}

    def put(self, event_id: str, tool: str, items: list[dict], source: str | None = None) -> None:
        """source: the event ID of the entry this result was computed from (a detector run's query)."""
        self._entries[event_id] = (tool, copy.deepcopy(items), source)

    def __contains__(self, event_id) -> bool:
        return event_id in self._entries

    def describe(self) -> list[str]:
        return [f"{eid} ({tool}{f' on {source}' if source else ''}, {len(items)} items)"
                for eid, (tool, items, source) in self._entries.items()]

    def _entry(self, event_id, tool: str, arg: str) -> tuple[list[dict], str | None]:
        if not isinstance(event_id, str) or not EVENT_ID.match(event_id):
            raise ScratchpadError(f"{arg} must look like EV-NNNN (the event_id of a {tool} result you received), "
                                  f"got {event_id!r}")
        if event_id not in self._entries:
            listed = "; ".join(self.describe()) or "none yet"
            raise ScratchpadError(f"no scratchpad entry {event_id}; entries: {listed}")
        found, items, source = self._entries[event_id]
        if found != tool:
            raise ScratchpadError(f"{event_id} is a {found} result; give the event ID of a {tool} result")
        return copy.deepcopy(items), source

    def flows(self, event_id, arg: str = "event_id") -> list[dict]:
        """The flows a query_flows event saved, as copies. arg names the model's argument in error messages."""
        items, _ = self._entry(event_id, "query_flows", arg)
        if not items:
            raise ScratchpadError(f"{event_id} returned no flows; there is nothing to run")
        return items

    def predictions(self, event_id, arg: str = "detector_event_id") -> tuple[str | None, list[dict]]:
        """A run_detector event's query event ID and its predictions, as copies."""
        items, source = self._entry(event_id, "run_detector", arg)
        return source, items

    def read(self, event_id=None, offset=0, limit=3, fields=None, flow_id=None) -> dict:
        """Read a deterministic page of stored results, without recomputing or mutating them."""
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= MAX_READ:
            raise ScratchpadError("offset must be nonnegative and limit must be 1-10")
        if event_id is None:
            if fields is not None or flow_id is not None:
                raise ScratchpadError("supply an event_id to filter rows or fields")
            items = [{"event_id": eid, "tool": tool, "source_event_id": source, "rows": len(rows),
                      "fields": sorted({k for row in rows for k in row})}
                     for eid, (tool, rows, source) in self._entries.items()]
            page = items[offset:offset + limit]
            return {"entries": page, "total": len(items), "offset": offset,
                    "next_offset": offset + len(page) if offset + len(page) < len(items) else None}
        if not isinstance(event_id, str) or event_id not in self._entries:
            raise ScratchpadError("unknown event_id; list scratchpad entries first")
        tool, items, source = self._entries[event_id]
        if flow_id is not None:
            if not isinstance(flow_id, str) or not any(r.get("flow_id") == flow_id for r in items):
                raise ScratchpadError("flow_id is not present in this stored result")
            items = [r for r in items if r.get("flow_id") == flow_id]
        if fields is not None:
            if not isinstance(fields, list) or not fields or any(not isinstance(k, str) for k in fields):
                raise ScratchpadError("fields must be a nonempty list of field names")
            available = {k for row in items for k in row}
            if not set(fields) <= available:
                raise ScratchpadError(f"unknown fields; available: {', '.join(sorted(available))}")
        page = items[offset:offset + limit]
        if fields is not None:
            keys = set(fields) | {"flow_id", "passage_id"}
            page = [{k: v for k, v in r.items() if k in keys} for r in page]
        return copy.deepcopy({"source_event_id": event_id, "source_tool": tool, "parent_event_id": source,
                              "total": len(items), "offset": offset, "next_offset":
                              offset + len(page) if offset + len(page) < len(items) else None, "rows": page})

    def clear(self) -> None:
        self._entries.clear()
