"""The JSON the model must produce each turn, and tolerant parsing of free-text replies (spec 6.1 and 6.5)."""
import json
import re

import jsonschema

from agent.config import CERTAINTIES, CLASSES, DECISIONS, TOOL_NAMES

ACTION_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "thought": {"type": "string"},
        "action": {"type": "string", "enum": list(TOOL_NAMES) + ["final"]},
        "args": {"type": "object",
                 "properties": {"case_id": {"type": "string"}, "class": {"type": "string", "enum": list(CLASSES)},
                                "top_k": {"type": "integer"}, "query": {"type": "string"}},
                 "additionalProperties": False},
    },
    "required": ["thought", "action", "args"],
    "additionalProperties": False,
}

_IDS = {"type": "array", "items": {"type": "string"}}
_CLAIM = {"type": "object", "properties": {"claim": {"type": "string"}, "evidence_ids": _IDS},
          "required": ["claim", "evidence_ids"], "additionalProperties": False}
_SECURITY_CLAIM = {"type": "object",
                   "properties": {"claim": {"type": "string"}, "passage_ids": _IDS, "evidence_ids": _IDS},
                   "required": ["claim", "passage_ids", "evidence_ids"], "additionalProperties": False}

ASSESSMENT_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "decision": {"type": "string", "enum": list(DECISIONS)},
        "certainty": {"type": "string", "enum": list(CERTAINTIES)},
        "certainty_reason": {"type": "string"},
        "justification": {
            "type": "object",
            "properties": {
                "observed_behaviour": {"type": "array", "items": _CLAIM, "maxItems": 4},
                "model_evidence": {
                    "type": "object",
                    "properties": {"explained_class": {"enum": list(CLASSES) + [None]},
                                   "output_scale": {"const": "probability"},
                                   "claims": {"type": "array", "items": _CLAIM, "maxItems": 3}},
                    "required": ["explained_class", "output_scale", "claims"], "additionalProperties": False},
                "security_interpretation": {"type": "array", "items": _SECURITY_CLAIM, "maxItems": 3},
                "uncertainty": {"type": "array", "items": _CLAIM, "maxItems": 3},
            },
            "required": ["observed_behaviour", "model_evidence", "security_interpretation", "uncertainty"],
            "additionalProperties": False,
        },
    },
    "required": ["decision", "certainty", "certainty_reason", "justification"],
    "additionalProperties": False,
}

_VALIDATOR = jsonschema.Draft7Validator(ASSESSMENT_SCHEMA)


class ParseError(ValueError):
    """The model's reply holds no usable JSON object."""


def _balanced_objects(text: str):
    """Yield every substring that starts at a '{' and ends at its matching '}', respecting JSON strings."""
    for start in (i for i, ch in enumerate(text) if ch == "{"):
        depth, in_string, escaped = 0, False, False
        for j in range(start, len(text)):
            ch = text[j]
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
            elif ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    yield text[start:j + 1]
                    break


def parse_json_object(text: str) -> dict:
    """The first complete JSON object in the reply, after any <think> block; code fences and chatter are ignored."""
    if "<think>" in text and "</think>" not in text:
        raise ParseError("the reply stopped inside its thinking block")
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
    for candidate in _balanced_objects(text):
        try:
            obj = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return obj
    raise ParseError("expected a JSON object")


def check_assessment_shape(obj) -> list[str]:
    """Schema errors as readable lines; an empty list means the shape is valid."""
    errors = sorted(_VALIDATOR.iter_errors(obj), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(str(p) for p in e.absolute_path) or '(top level)'}: {e.message}" for e in errors]
