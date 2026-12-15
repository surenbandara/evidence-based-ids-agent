"""The scratchpad: every tool result is kept under the event ID that produced it, for the rest of the chat session.

A tool that works on earlier results (run_detector) gets an event ID from the model, not the data itself: the
harness looks the flows up here, so the model never has to copy flow values and cannot change them.
"""
import copy
import re

EVENT_ID = re.compile(r"^EV-\d{4}$")


class ScratchpadError(ValueError):
    """The model pointed at an entry that does not exist or cannot be used; the message goes back to it."""


class Scratchpad:
    def __init__(self) -> None:
        self._entries: dict[str, tuple[str, list[dict]]] = {}

    def put(self, event_id: str, tool: str, items: list[dict]) -> None:
        self._entries[event_id] = (tool, copy.deepcopy(items))

    def describe(self) -> list[str]:
        return [f"{eid} ({tool}, {len(items)} items)" for eid, (tool, items) in self._entries.items()]

    def flows(self, event_id) -> list[dict]:
        """The flows a query_flows event returned, as copies."""
        if not isinstance(event_id, str) or not EVENT_ID.match(event_id):
            raise ScratchpadError(f"event_id must look like EV-NNNN (the event_id of a query_flows result you received), got {event_id!r}")
        if event_id not in self._entries:
            listed = "; ".join(self.describe()) or "none yet"
            raise ScratchpadError(f"no scratchpad entry {event_id}; entries: {listed}")
        tool, items = self._entries[event_id]
        if tool != "query_flows":
            raise ScratchpadError(f"{event_id} is a {tool} result; give the event ID of a query_flows result")
        if not items:
            raise ScratchpadError(f"{event_id} returned no flows; there is nothing to run")
        return copy.deepcopy(items)

    def clear(self) -> None:
        self._entries.clear()
