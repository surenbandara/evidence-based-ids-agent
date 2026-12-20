"""LLM check (slow): in a full investigation, does Qwen3 use every tool it needs and give a valid answer?

Runs the real agent on the real flow database and tools, with the configured limits (configs/system.json) and the
category fixed to full_investigation (as --category does). Passes when, for the flow the question names,
explain_prediction succeeds (so the model gave it a query and the detector run made on that query) and
inspect_traffic succeeds; for flows the detector calls an attack, retrieve_knowledge returns passages; and the
validator finds the answer structurally valid. Whether its claims are true is not checked here (manual review).

    ./run.sh llm-test
"""
import pytest

from system.agent import Agent, Limits

# (question, flow, whether the detector's verdict for it is an attack: case-019802 is scored benign)
QUESTIONS = [
    ("Why did the intrusion detector classify flow case-001773 the way it did? If it is an attack, explain how it "
     "was done and how to prevent it.", "case-001773", True),
    ("Investigate flow case-002449: what does the detector say, why, and how can such an attack be prevented?",
     "case-002449", True),
    ("Is flow case-019802 an attack? Explain the detector's reasoning.", "case-019802", False),
]


@pytest.mark.slow
@pytest.mark.parametrize("question, flow_id, attack", QUESTIONS, ids=[f"i{i + 1}" for i in range(len(QUESTIONS))])
def test_model_explains_the_verdict_with_traffic_shap_and_knowledge(llm_system, question, flow_id, attack):
    cfg, model, tools, tracer = llm_system
    agent = Agent(model, tracer, tools, system_prompt=cfg.prompt_path.read_text(),
                  limits=Limits.from_config(cfg), default_limit=cfg.default_limit, reply_format=cfg.reply_format, guide_first=cfg.guide_first)
    turn = agent.ask(question, category="full_investigation")
    calls = [e for e in turn.events if e.kind == "tool"]
    print(f"\n  question: {question}")
    for e in calls:
        print(f"  {e.event_id} {e.name} {e.status} {e.arguments} {e.summary or e.error}")
    print(f"  answer  : {turn.answer}  [{turn.status}, limit {turn.limit}]")
    print(f"  report  :\n{turn.report}")

    def ok(name):
        return [e for e in calls if e.name == name and e.status == "ok"]

    assert any(flow_id in [r["flow_id"] for r in e.result] for e in ok("explain_prediction")), "no explanation"
    assert any(flow_id in [r["flow_id"] for r in e.result] for e in ok("inspect_traffic")), "traffic not inspected"
    if attack:
        assert any(e.result for e in ok("retrieve_knowledge")), "no knowledge passages for an attack"
    v = turn.validation
    assert v["structurally_valid"], {k: v[k] for k in ("schema_validation", "evidence_validation",
                                                       "source_validation", "structural_validation")}
