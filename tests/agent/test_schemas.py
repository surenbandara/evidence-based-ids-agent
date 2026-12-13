import json

import pytest

from agent.schemas import ACTION_SCHEMA, ASSESSMENT_SCHEMA, ParseError, check_assessment_shape, parse_json_object
from tests.agent.conftest import assessment


def test_parse_variants():
    assert parse_json_object('{"a": 1}') == {"a": 1}
    assert parse_json_object('<think>\nhm {x}\n</think>\n\n```json\n{"a": "b } c"}\n```\nthanks') == {"a": "b } c"}
    assert parse_json_object('Action: {"a": {"b": [1, {"c": "\\"}"}]}} trailing') == {"a": {"b": [1, {"c": '"}'}]}}
    for bad in ["no json", "[1, 2]", "{broken", "", "<think>{\"a\": 1}"]:
        with pytest.raises(ParseError):
            parse_json_object(bad)


def test_schemas_compile_to_grammar():
    from llama_cpp.llama_grammar import LlamaGrammar
    for s in (ACTION_SCHEMA, ASSESSMENT_SCHEMA):
        LlamaGrammar.from_json_schema(json.dumps(s), verbose=False)


def test_assessment_shape():
    good = json.loads(assessment())
    assert check_assessment_shape(good) == []
    no_decision = dict(good)
    del no_decision["decision"]
    assert check_assessment_shape(no_decision)
    assert check_assessment_shape(dict(good, decision="maybe"))
    assert check_assessment_shape(dict(good, extra=1))
    too_many = json.loads(assessment(observed_behaviour=[{"claim": "c", "evidence_ids": ["E2"]}] * 5))
    assert check_assessment_shape(too_many)
    wrong_scale = json.loads(assessment(model_evidence={"explained_class": None, "output_scale": "logit", "claims": []}))
    assert check_assessment_shape(wrong_scale)


def test_action_schema_shape():
    assert ACTION_SCHEMA["properties"]["action"]["enum"][-1] == "final"
    assert set(ACTION_SCHEMA["required"]) >= {"thought", "action"}
