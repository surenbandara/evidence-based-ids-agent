"""LLM check (slow): does Qwen3 query the flows first, then point run_detector at that query's event ID?

Runs the real agent on the real flow database and detector, up to 4 model calls per question.
Passes when a run_detector call succeeds on the event ID of an earlier successful query_flows call, and its
result covers the flow the question names. The model's text answer is not checked.

    ./run.sh llm-test
"""
import json

import pytest

from system.agent import Agent
from system.config import load_config
from system.detector_tool import Detector
from system.query_tool import FlowQuery
from system.trace import Tracer
from tests.system.conftest import REPO

QUESTIONS = [
    ("Is flow case-001773 an attack? Check it with the intrusion detector.", "case-001773"),
    ("What does the intrusion detector say about flow case-002449?", "case-002449"),
    ("Run the intrusion detector on flow case-019802 and tell me the most likely class.", "case-019802"),
]


@pytest.fixture(scope="module")
def system():
    cfg = load_config(REPO / "configs" / "system.json")
    for path in (cfg.db_path, cfg.model_path, cfg.benign_reference_path, cfg.detector_dir / "model.json"):
        if not path.is_file():
            pytest.skip(f"{path} is missing; run setup.sh, train_model.sh and generate_dataset.sh first")
    from system.llm import LlamaChatModel
    flows = FlowQuery(cfg.db_path, json.loads(cfg.benign_reference_path.read_text()), cfg.query_seconds)
    return cfg, LlamaChatModel.from_config(cfg), flows, Detector(cfg.detector_dir), Tracer(REPO / "runs" / "llm-test")


@pytest.mark.slow
@pytest.mark.parametrize("question, flow_id", QUESTIONS, ids=[f"d{i + 1}" for i in range(len(QUESTIONS))])
def test_model_points_run_detector_at_its_query(system, question, flow_id):
    cfg, model, flows, detector, tracer = system
    agent = Agent(model, tracer, flows=flows, detector=detector, system_prompt=cfg.prompt_path.read_text(),
                  max_model_calls=4, max_tokens=cfg.max_tokens, default_limit=cfg.default_limit)
    turn = agent.ask(question)
    tools = [e for e in turn.events if e.kind == "tool"]
    print(f"\n  question: {question}")
    for e in tools:
        print(f"  {e.event_id} {e.name} {e.status} {e.arguments} {e.summary or e.error}")
    print(f"  answer  : {turn.answer}")
    queries = {e.event_id for e in tools if e.name == "query_flows" and e.status == "ok"}
    runs = [e for e in tools if e.name == "run_detector" and e.status == "ok"]
    assert queries, "no successful query_flows call"
    assert runs, "no successful run_detector call"
    assert runs[0].arguments["event_id"] in queries
    assert flow_id in [r["flow_id"] for r in runs[0].result]
