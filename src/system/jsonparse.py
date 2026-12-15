"""Tolerant parsing of the model's reply: the first complete JSON object, ignoring thinking, fences and chatter."""
import json
import re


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
