"""How an answer is handled (the user's decision of 2026-12-20, after evaluation run 2): the model's first answer is
final. The system does not turn it back with what to fix: it validates it, and the report says whether the
investigation is complete and what is wrong. A decision made without every required tool, or an answer that fails
validation, makes the investigation incomplete. Only a reply that is not a usable JSON action is sent back (tests in
test_agent), since no answer can be built from it."""
import json

from system.agent import Agent, answer_only_schema
from system.trace import Tracer
from tests.system.test_agent import (FakeModel, assessment, detect, explain, fake_tools, inspect, knowledge,
                                     make_agent, make_limits, query)
from tests.system.test_compaction import notes

__all__ = ["make_agent"]  # the fixture, imported for pytest

FULL = "full_investigation"
ALL_FIVE = [query("flow_id = 'case-000101'"), inspect("EV-0002"), detect("EV-0002"), explain("EV-0002", "EV-0006"),
            knowledge(["SYN flood"])]
EVIDENCE = dict(detector="EV-0006", inspect="EV-0004", explain="EV-0008", knowledge="EV-0010")


def edited(change) -> str:
    reply = json.loads(assessment(**EVIDENCE))
    change(reply["args"]["assessment"])
    return json.dumps(reply)


def errors(turn) -> list[str]:
    return turn.validation["structural_validation"]["errors"]


def test_an_answer_that_fails_validation_is_final_and_its_errors_are_reported(make_agent):
    wrong = edited(lambda a: a["model_explanation"][0].update(evidence_ids=["EV-0008"]))
    agent, model, _ = make_agent(ALL_FIVE + [wrong, assessment(**EVIDENCE)], category=FULL, max_model_calls=12)
    turn = agent.ask("Investigate case-000101.")
    assert len(model.calls) == 6  # the corrected answer is never asked for
    assert not [e for e in turn.events if e.status == "rejected"]
    assert turn.response["assessment"]["decision"] == "attack" and turn.validation["structurally_valid"] is False
    assert any("cite inspection confirming the same observed feature value" in e for e in errors(turn))
    assert turn.status == "incomplete" and turn.answer.startswith("Evidence validation failed")


def test_a_justification_without_a_passage_is_reported_not_sent_back(make_agent):
    wrong = edited(lambda a: a["scientific_justification"][0].update(source_citations=[]))
    agent, model, _ = make_agent(ALL_FIVE + [wrong, assessment(**EVIDENCE)], category=FULL, max_model_calls=12)
    turn = agent.ask("Investigate case-000101.")
    assert len(model.calls) == 6
    assert "assessment.scientific_justification[0] cites no passage" in errors(turn)
    assert turn.status == "incomplete"


def test_a_decision_without_every_required_tool_is_kept_and_reported_incomplete(make_agent):
    agent, model, _ = make_agent([query("flow_id = 'case-000101'"), detect("EV-0002"),
                                  assessment("attack", detector="EV-0004"), inspect("EV-0002")],
                                 category=FULL, max_model_calls=10)
    turn = agent.ask("Investigate case-000101.")
    assert len(model.calls) == 3  # the inspect_traffic reply is never asked for
    assert not [e for e in turn.events if e.status == "rejected"]
    assert turn.response["assessment"]["decision"] == "attack"
    assert turn.validation["tool_validation"]["missing_tools"] == ["inspect_traffic", "explain_prediction",
                                                                   "retrieve_knowledge"]
    assert turn.status == "incomplete"


def test_a_valid_answer_after_every_required_tool_is_completed(make_agent):
    agent, model, _ = make_agent(ALL_FIVE + [assessment(**EVIDENCE)], category=FULL, max_model_calls=12)
    turn = agent.ask("Investigate case-000101.")
    assert len(model.calls) == 6
    assert turn.status == "completed" and turn.validation["structurally_valid"] is True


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


def test_each_tool_result_says_which_required_tools_are_still_needed(make_agent):
    """Dev check 4 and run 2: the model answered before retrieve_knowledge although the brief and the prompt named
    it; each result now says what a complete investigation still needs (information, not a turned-back answer)."""
    agent, model, _ = make_agent(ALL_FIVE + [assessment(**EVIDENCE)], category=FULL, max_model_calls=12)
    agent.ask("Investigate case-000101.")
    after_query = model.calls[1]["messages"][-1]["content"]
    assert ("Still needed for a complete investigation: inspect_traffic, run_detector, explain_prediction, "
            "retrieve_knowledge.") in after_query
    after_explain = model.calls[4]["messages"][-1]["content"]
    assert "Still needed for a complete investigation: retrieve_knowledge." in after_explain
    assert "Every required tool has given a result." in model.calls[5]["messages"][-1]["content"]


def test_an_empty_search_is_named_in_what_is_still_needed(make_agent):
    agent, model, _ = make_agent(ALL_FIVE[:4] + [knowledge(["quantum"]), assessment("insufficient_evidence",
                                                                                    suspected=None)],
                                 category=FULL, max_model_calls=12)
    agent.ask("Investigate case-000101.")
    assert ("Still needed for a complete investigation: retrieve_knowledge (no passage found yet)."
            in model.calls[5]["messages"][-1]["content"])
