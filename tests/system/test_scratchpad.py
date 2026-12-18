import pytest

from system.scratchpad import Scratchpad, ScratchpadError

FLOWS = [{"flow_id": "case-000101", "proto": "tcp"}, {"flow_id": "case-000104", "proto": "tcp"}]


def test_flows_come_back_from_a_query_entry():
    pad = Scratchpad()
    pad.put("EV-0002", "query_flows", FLOWS)
    assert pad.flows("EV-0002") == FLOWS
    assert pad.describe() == ["EV-0002 (query_flows, 2 items)"]


@pytest.mark.parametrize("event_id, message", [
    ("EV-0009", "no scratchpad entry EV-0009; entries: EV-0002 \\(query_flows, 2 items\\)"),
    ("case-000101", "event_id must look like EV-NNNN"),
    (None, "event_id must look like EV-NNNN"),
    ("EV-0004", "EV-0004 is a run_detector result"),
    ("EV-0006", "EV-0006 returned no flows"),
])
def test_bad_references_are_refused_with_a_reason(event_id, message):
    pad = Scratchpad()
    pad.put("EV-0002", "query_flows", FLOWS)
    pad.put("EV-0004", "run_detector", [{"flow_id": "case-000101", "benign": 1.0}])
    pad.put("EV-0006", "query_flows", [])
    with pytest.raises(ScratchpadError, match=message):
        pad.flows(event_id)


def test_entries_are_copies_and_clear_empties_the_pad():
    pad = Scratchpad()
    pad.put("EV-0002", "query_flows", FLOWS)
    pad.flows("EV-0002")[0]["proto"] = "udp"
    assert pad.flows("EV-0002")[0]["proto"] == "tcp"
    pad.clear()
    assert pad.describe() == []


PREDICTIONS = [{"flow_id": "case-000101", "benign": 0.1, "syn_flood": 0.0, "port_scan": 0.9, "ftp_bruteforce": 0.0}]


def test_detector_results_come_back_with_the_query_they_ran_on():
    pad = Scratchpad()
    pad.put("EV-0002", "query_flows", FLOWS)
    pad.put("EV-0004", "run_detector", PREDICTIONS, source="EV-0002")
    assert pad.predictions("EV-0004") == ("EV-0002", PREDICTIONS)
    assert pad.describe() == ["EV-0002 (query_flows, 2 items)", "EV-0004 (run_detector on EV-0002, 1 items)"]


@pytest.mark.parametrize("event_id, message", [
    ("EV-0002", "EV-0002 is a query_flows result; give the event ID of a run_detector result"),
    ("EV-0009", "no scratchpad entry EV-0009"),
    ("case-000101", "detector_event_id must look like EV-NNNN \\(the event_id of a run_detector result"),
])
def test_bad_detector_references_are_refused_with_a_reason(event_id, message):
    pad = Scratchpad()
    pad.put("EV-0002", "query_flows", FLOWS)
    pad.put("EV-0004", "run_detector", PREDICTIONS, source="EV-0002")
    with pytest.raises(ScratchpadError, match=message):
        pad.predictions(event_id)


def test_a_format_error_names_the_argument_the_model_filled_in():
    with pytest.raises(ScratchpadError, match="query_event_id must look like EV-NNNN"):
        Scratchpad().flows("case-000101", arg="query_event_id")
