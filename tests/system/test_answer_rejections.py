"""How a turned-back answer is handled. From the first evaluation run (2026-12-20): the model resent the same rejected
answer up to 9 times, read "Missing tools: retrieve_knowledge" as "the tool is not available", and repeated tools it
had already used; the rejected drafts filled the context before compaction could run."""
import json

from system.agent import Agent, answer_only_schema
from system.trace import Tracer
from tests.system.test_agent import (FakeModel, assessment, detect, explain, fake_tools, inspect, knowledge,
                                     make_agent, make_limits, query)
from tests.system.test_compaction import notes

__all__ = ["make_agent"]  # the fixture, imported for pytest

FULL = "full_investigation"


def cites_only_the_explanation(**evidence):
    """A complete answer whose TreeSHAP claim cites the explanation but not the inspection showing the same value."""
    reply = json.loads(assessment(**evidence))
    reply["args"]["assessment"]["model_explanation"][0]["evidence_ids"] = [evidence["explain"]]
    return json.dumps(reply)


ALL_FIVE = [query("flow_id = 'case-000101'"), inspect("EV-0002"), detect("EV-0002"), explain("EV-0002", "EV-0006"),
            knowledge(["SYN flood"])]
EVIDENCE = dict(detector="EV-0006", inspect="EV-0004", explain="EV-0008", knowledge="EV-0010")


def test_a_rejected_answer_is_not_sent_back_only_what_was_wrong_with_it(make_agent):
    draft = assessment("attack", detector="EV-0004")
    agent, model, _ = make_agent([query("flow_id = 'case-000101'"), detect("EV-0002"), draft,
                                  assessment("insufficient_evidence", suspected=None)],
                                 category=FULL, max_model_calls=6)
    turn = agent.ask("Investigate case-000101.")
    sent = model.calls[3]["messages"]
    assert sent[-2]["role"] == "assistant" and '"decision"' not in sent[-2]["content"]
    assert sent[-1]["content"].startswith("Your answer (decision attack, suspected class port_scan) was not accepted")
    rejected = [e for e in turn.events if e.status == "rejected"]
    assert rejected[0].result == draft  # the trace keeps the whole draft


def test_the_missing_tool_rejection_says_the_tools_are_available_and_which_to_call(make_agent):
    agent, _, _ = make_agent([query("flow_id = 'case-000101'"), detect("EV-0002"),
                              assessment("attack", detector="EV-0004"),
                              assessment("insufficient_evidence", suspected=None)],
                             category=FULL, max_model_calls=6)
    turn = agent.ask("Investigate case-000101.")
    error = [e for e in turn.events if e.status == "rejected"][0].error
    assert "none yet from: inspect_traffic, explain_prediction, retrieve_knowledge" in error
    assert "These tools are available: call inspect_traffic next" in error
    assert "Missing tools" not in error


def test_a_second_answer_still_without_a_required_tool_ends_the_investigation_incomplete(make_agent):
    attack = assessment("attack", detector="EV-0004")
    agent, model, _ = make_agent([query("flow_id = 'case-000101'"), detect("EV-0002"), attack, attack,
                                  inspect("EV-0002")], category=FULL, max_model_calls=10)
    turn = agent.ask("Investigate case-000101.")
    assert len(model.calls) == 4  # one retry, then it stops: the inspect_traffic reply is never asked for
    assert turn.status == "incomplete" and turn.response["assessment"]["decision"] == "insufficient_evidence"


def test_a_second_answer_with_every_tool_done_is_kept_and_marked_not_valid(make_agent):
    wrong = cites_only_the_explanation(**EVIDENCE)
    agent, model, _ = make_agent(ALL_FIVE + [wrong, wrong, wrong], category=FULL, max_model_calls=12)
    turn = agent.ask("Investigate case-000101.")
    assert len(model.calls) == 7
    # the model's decision is kept for the audit; an unverified answer is never reported as completed
    assert turn.response["assessment"]["decision"] == "attack" and turn.validation["structurally_valid"] is False
    assert turn.status == "incomplete" and turn.answer.startswith("Evidence validation failed")
    assert turn.events[-1].name == "answer" and turn.events[-1].summary["retries"] == 1


def test_a_new_tool_result_gives_the_model_another_try(make_agent):
    attack = assessment("attack", detector="EV-0004")
    agent, model, _ = make_agent([query("flow_id = 'case-000101'"), detect("EV-0002"), attack,
                                  inspect("EV-0002"), attack, assessment("insufficient_evidence", suspected=None)],
                                 category=FULL, max_model_calls=10)
    turn = agent.ask("Investigate case-000101.")
    assert len(model.calls) == 6
    assert turn.response["assessment"]["decision"] == "insufficient_evidence"
    assert not any("could not produce a validated answer" in x for x in turn.response["limitations"])


def test_a_citation_error_points_to_the_scratchpad(make_agent):
    wrong = cites_only_the_explanation(**EVIDENCE)
    agent, _, _ = make_agent(ALL_FIVE + [wrong, assessment(**EVIDENCE)], category=FULL, max_model_calls=12)
    turn = agent.ask("Investigate case-000101.")
    error = [e for e in turn.events if e.status == "rejected"][0].error
    assert "add EV-0004 (the inspect_traffic result for case-000101) to model_explanation[0].evidence_ids" in error
    assert "read_scratchpad" in error
    assert turn.status == "completed" and turn.validation["structurally_valid"] is True


def test_an_empty_required_section_says_what_to_fill_it_with(make_agent):
    reply = json.loads(assessment(**EVIDENCE))
    reply["args"]["assessment"]["scientific_justification"] = []
    agent, _, _ = make_agent(ALL_FIVE + [json.dumps(reply), assessment(**EVIDENCE)], category=FULL,
                             max_model_calls=12)
    turn = agent.ask("Investigate case-000101.")
    error = [e for e in turn.events if e.status == "rejected"][0].error
    assert ('fill assessment.scientific_justification with claims citing EV-0010 '
            '(source_citations with passage_id one of TINY-SYN-01') in error


def test_repeating_a_call_after_being_told_what_is_missing_names_it_and_does_not_force_an_answer(make_agent):
    attack = assessment("attack", detector="EV-0004")
    agent, model, _ = make_agent([query("flow_id = 'case-000101'"), detect("EV-0002"), attack,
                                  detect("EV-0002"), detect("EV-0002"), inspect("EV-0002"),
                                  assessment("insufficient_evidence", suspected=None)],
                                 category=FULL, max_model_calls=10)
    turn = agent.ask("Investigate case-000101.")
    repeats = [e for e in turn.events if e.kind == "tool" and e.status == "error"]
    assert "Not called yet: inspect_traffic, explain_prediction, retrieve_knowledge" in repeats[-1].error
    assert model.calls[5]["schema"] != answer_only_schema(FULL, allow_source_citations=False)
    assert turn.limit != "repeat" and [e.name for e in turn.events if e.kind == "tool"][-1] == "inspect_traffic"


def test_a_nearly_full_context_is_compacted_before_an_answer_is_forced(tmp_path, flow_db, knowledge_file):
    # ten inspected flows fill a 3,500-token context past "nearly full" (and past compact_at) in one step
    replies = [query("1 = 1", limit=10), inspect("EV-0002"), notes(("Ten flows.", ["EV-0004"])),
               detect("EV-0002"), assessment("insufficient_evidence", suspected=None)]
    model = FakeModel(replies)
    agent = Agent(model, Tracer(tmp_path / "runs", session_id="S1"), fake_tools(flow_db, knowledge_file),
                  system_prompt="SYS", limits=make_limits(max_model_calls=8, n_ctx=3500), default_limit=5,
                  compact_at=0.3)
    turn = agent.ask("Investigate case-000101.", category=FULL)
    assert [e.name for e in turn.events if e.kind == "model"][:3] == ["action", "action", "compact"]
    assert model.calls[3]["schema"] != answer_only_schema(FULL, allow_source_citations=False)  # not forced
    assert turn.limit != "context"
