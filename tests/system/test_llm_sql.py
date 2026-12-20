"""LLM check (slow): for each question, does Qwen3 write a condition that finds exactly the right flows?

Runs the real agent (prompt, schema, tracer, query tool) on the real flow database, one model call per question
with the category fixed to flow_query (as --category does), and compares the flows the model's condition matches with those of a reference condition.
Edit sql_questions.json as the tool and prompt change. Traces go to runs/llm-test/.

    ./run.sh llm-test        (or: pytest tests/system/test_llm_sql.py -m slow -s)
"""
import dataclasses
import json
from pathlib import Path

import pytest

from system.agent import Agent, Limits

QUESTIONS = json.loads((Path(__file__).parent / "sql_questions.json").read_text())


@pytest.mark.slow
@pytest.mark.parametrize("item", QUESTIONS, ids=[f"q{i + 1:02d}" for i in range(len(QUESTIONS))])
def test_model_writes_a_condition_that_finds_the_right_flows(llm_system, item):
    cfg, model, tools, tracer = llm_system
    agent = Agent(model, tracer, tools, system_prompt=cfg.prompt_path.read_text(),
                  limits=dataclasses.replace(Limits.from_config(cfg), max_model_calls=1),
                  default_limit=cfg.default_limit, reply_format=cfg.reply_format, guide_first=cfg.guide_first)
    tool = tools.flows
    expected = tool.matching_ids(item["reference"])
    turn = agent.ask(item["question"], category="flow_query")
    calls = [e for e in turn.events if e.kind == "tool"]
    sql = calls[0].arguments.get("where") if calls else None
    got = tool.matching_ids(sql) if calls and calls[0].status == "ok" else None
    print(f"\n  question : {item['question']}\n  model SQL: {sql}\n  reference: {item['reference']}"
          f"\n  matched  : model {len(got) if got is not None else '-'}, reference {len(expected)}"
          f"\n  trace    : {[(e.event_id, e.kind, e.name, e.status, round(e.duration_ms)) for e in turn.events]}")
    assert calls, f"the model did not query: {turn.events[0].result}"
    assert calls[0].status == "ok", calls[0].error
    assert got == expected
