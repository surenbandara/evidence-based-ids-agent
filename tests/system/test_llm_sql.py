"""LLM check (slow): for each question, does Qwen3 write a condition that finds exactly the right flows?

Runs the real agent (prompt, schema, tracer, query tool) on the real flow database, one model call per question,
and compares the flows the model's condition matches with those of a reference condition.
Edit sql_questions.json as the tool and prompt change. Traces go to runs/llm-test/.

    ./run.sh llm-test        (or: pytest tests/system/test_llm_sql.py -m slow -s)
"""
import json
from pathlib import Path

import pytest

from system.agent import Agent
from system.config import load_config
from system.detector_tool import Detector
from system.query_tool import FlowQuery
from system.trace import Tracer
from tests.system.conftest import REPO

QUESTIONS = json.loads((Path(__file__).parent / "sql_questions.json").read_text())


@pytest.fixture(scope="module")
def system():
    cfg = load_config(REPO / "configs" / "system.json")
    for path in (cfg.db_path, cfg.model_path, cfg.benign_reference_path):
        if not path.is_file():
            pytest.skip(f"{path} is missing; run setup.sh, train_model.sh and generate_dataset.sh first")
    from system.llm import LlamaChatModel
    model = LlamaChatModel.from_config(cfg)
    tool = FlowQuery(cfg.db_path, json.loads(cfg.benign_reference_path.read_text()), cfg.query_seconds)
    tracer = Tracer(REPO / "runs" / "llm-test")
    return cfg, model, tool, tracer, Detector(cfg.detector_dir)


@pytest.mark.slow
@pytest.mark.parametrize("item", QUESTIONS, ids=[f"q{i + 1:02d}" for i in range(len(QUESTIONS))])
def test_model_writes_a_condition_that_finds_the_right_flows(system, item):
    cfg, model, tool, tracer, detector = system
    agent = Agent(model, tracer, flows=tool, detector=detector, system_prompt=cfg.prompt_path.read_text(),
                  max_model_calls=1, max_tokens=cfg.max_tokens, default_limit=cfg.default_limit)
    expected = tool.matching_ids(item["reference"])
    turn = agent.ask(item["question"])
    calls = [e for e in turn.events if e.kind == "tool"]
    sql = calls[0].arguments.get("where") if calls else None
    got = tool.matching_ids(sql) if calls and calls[0].status == "ok" else None
    print(f"\n  question : {item['question']}\n  model SQL: {sql}\n  reference: {item['reference']}"
          f"\n  matched  : model {len(got) if got is not None else '-'}, reference {len(expected)}"
          f"\n  trace    : {[(e.event_id, e.kind, e.name, e.status, round(e.duration_ms)) for e in turn.events]}")
    assert calls, f"the model did not query: {turn.events[0].result}"
    assert calls[0].status == "ok", calls[0].error
    assert got == expected
