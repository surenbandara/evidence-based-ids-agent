from agent.config import TOOL_NAMES
from agent.prompts import (ASSESSMENT_REQUEST, CLOSING_REQUEST, rejection_message, revision_request, system_prompt,
                           task_message)


def test_system_prompt_rules():
    for constrained in (False, True):
        p = system_prompt(TOOL_NAMES, constrained=constrained)
        assert all(t in p for t in TOOL_NAMES) and "insufficient_evidence" in p and "0.5" in p and "0.2" in p
        assert "evidence ID" in p and '"action": "final"' in p
        assert len(p.split()) < 700
    assert "security_interpretation" in system_prompt(TOOL_NAMES, constrained=False)


def test_turn_messages():
    assert "case-000123" in task_message("case-000123", [])
    m = task_message("case-000123", ["Observation E1 (run_detector, ok):\nx"])
    assert "Observation E1" in m
    assert "Rejected: bad args" in rejection_message("bad args")
    r = revision_request([{"check": 4, "section": "observed_behaviour", "index": 0, "message": "number 44 is not in"}])
    assert "number 44 is not in" in r and "observed_behaviour" in r
    assert "JSON" in ASSESSMENT_REQUEST and "budget" in CLOSING_REQUEST.lower()


def test_worked_example_is_a_valid_assessment():
    from agent.prompts import EXAMPLE_ACTIONS, EXAMPLE_ASSESSMENT
    from agent.schemas import check_assessment_shape
    check_assessment_shape(EXAMPLE_ASSESSMENT)
    assert [a["action"] for a in EXAMPLE_ACTIONS] == ["search_knowledge", "final"]
    for constrained in (False, True):
        p = system_prompt(TOOL_NAMES, constrained=constrained)
        assert "NMAP-01" in p and '"decision": "port_scan"' in p and "case-000000" not in p
