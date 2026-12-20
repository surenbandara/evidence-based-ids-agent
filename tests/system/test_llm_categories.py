"""LLM check (slow): does Qwen3 name the right query category, call the tools it needs and give a valid answer?

One question for each category the other LLM checks do not cover (full_investigation: test_llm_investigation;
flow_query and unsupported_query: test_llm_react). The model names the category itself. Passes when the category
is the expected one, every required tool succeeded (status completed) and the validator finds the answer
structurally valid. Whether its claims are true is not checked here (manual review).

    ./run.sh llm-test
"""
import pytest

from system.agent import Agent, Limits

QUESTIONS = [
    ("How do the values of flow case-001773 compare with normal benign traffic?", "traffic_comparison"),
    ("What does the intrusion detector predict for flow case-002449, and which features drove that prediction?",
     "prediction_explanation"),
    ("Summarise the evidence about flow case-019802: the detector's verdict, its explanation and the traffic.",
     "evidence_summary"),
    ("How can a TCP SYN flood be mitigated?", "security_knowledge"),
]


@pytest.mark.slow
@pytest.mark.parametrize("question, category", QUESTIONS, ids=[c for _, c in QUESTIONS])
def test_model_names_the_category_and_answers_it_validly(llm_system, question, category):
    cfg, model, tools, tracer = llm_system
    agent = Agent(model, tracer, tools, system_prompt=cfg.prompt_path.read_text(), limits=Limits.from_config(cfg),
                  default_limit=cfg.default_limit, reply_format=cfg.reply_format, guide_first=cfg.guide_first)
    turn = agent.ask(question)
    print(f"\n  question: {question}\n  category: {turn.category} (expected {category})")
    for e in turn.events:
        if e.kind == "tool":
            print(f"  {e.event_id} {e.name} {e.status} {e.arguments} {e.summary or e.error}")
    print(f"  report  :\n{turn.report}")
    v = turn.validation
    assert turn.category == category
    assert turn.status == "completed", v["tool_validation"]
    assert v["structurally_valid"], {k: v[k] for k in ("schema_validation", "evidence_validation",
                                                       "source_validation", "structural_validation")}
