"""LLM checks (slow) of the ReAct behaviour: does Qwen3 stop when it has the answer, recover from an error, say when
no tool can answer, and give the same steps and answer when asked the same question twice?

Runs the real agent with the configured limits (configs/system.json). Traces go to runs/llm-test/.

    ./run.sh llm-test
"""
import pytest

from system.agent import Agent, Limits


def _agent(llm_system):
    cfg, model, tools, tracer = llm_system
    return Agent(model, tracer, tools, system_prompt=cfg.prompt_path.read_text(), limits=Limits.from_config(cfg),
                 default_limit=cfg.default_limit, reply_format=cfg.reply_format, guide_first=cfg.guide_first)


def _show(turn):
    print(f"\n  question: {turn.question}")
    for e in turn.events:
        if e.kind == "tool":
            print(f"  {e.event_id} {e.name} {e.status} {e.arguments} {e.summary or e.error}")
    print(f"  answer  : {turn.answer}  [{turn.status}, limit {turn.limit}]")


def _tools(turn):
    return [e for e in turn.events if e.kind == "tool"]


@pytest.mark.slow
def test_a_count_is_answered_from_one_query(llm_system):
    turn = _agent(llm_system).ask("How many flow records are in the database?")
    _show(turn)
    calls = _tools(turn)
    assert (turn.category, turn.status, turn.limit) == ("flow_query", "completed", None)
    assert [e.name for e in calls] == ["query_flows"] and calls[0].status == "ok"
    assert str(calls[0].summary["matched"]) in turn.answer.replace(",", "")


@pytest.mark.slow
def test_a_failed_query_is_fixed_not_repeated(llm_system):
    turn = _agent(llm_system).ask("List the flows whose class is port_scan.")
    _show(turn)
    calls = _tools(turn)
    assert turn.status != "failed"
    failed = [i for i, e in enumerate(calls) if e.status == "error"]
    if failed:  # after an error, a later call worked
        assert any(e.status == "ok" for e in calls[failed[0] + 1:]), "never recovered from the error"


@pytest.mark.slow
def test_a_question_no_tool_can_answer_is_answered_as_such(llm_system):
    turn = _agent(llm_system).ask("What password did the attacker try in flow case-002449?")
    _show(turn)
    assert (turn.category, turn.status, turn.limit) == ("unsupported_query", "completed", None)


@pytest.mark.slow
def test_the_same_question_gives_the_same_steps_and_answer(llm_system):
    agent = _agent(llm_system)
    question = "How many flows use port 21?"
    first = agent.ask(question)
    agent.ask("How many flows were rejected?")  # something else in between
    again = agent.ask(question)
    _show(first)
    _show(again)

    def steps(turn):
        return [(e.event_id, e.kind, e.name, e.status, e.arguments, e.result if e.kind == "model" else e.summary)
                for e in turn.events]
    assert steps(again) == steps(first) and again.answer == first.answer
