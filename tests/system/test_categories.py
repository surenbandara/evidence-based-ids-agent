from system.categories import CATEGORIES, CATEGORY_NAMES, brief, case_in
from system.query_tool import FlowQuery


def test_the_categories_and_the_tools_each_requires():
    assert CATEGORY_NAMES == ("full_investigation", "traffic_comparison", "prediction_explanation",
                              "evidence_summary", "security_knowledge", "flow_query", "unsupported_query")
    assert CATEGORIES["full_investigation"].required_tools == (
        "query_flows", "inspect_traffic", "run_detector", "explain_prediction", "retrieve_knowledge")
    assert CATEGORIES["traffic_comparison"].required_tools == ("query_flows", "inspect_traffic")
    assert CATEGORIES["security_knowledge"].required_tools == ("retrieve_knowledge",)
    assert CATEGORIES["unsupported_query"].required_tools == ()
    assert [c for c in CATEGORY_NAMES if CATEGORIES[c].needs_case] == [
        "full_investigation", "traffic_comparison", "prediction_explanation", "evidence_summary"]


def test_the_case_is_read_from_the_question_not_from_the_model():
    assert case_in("Investigate flow CASE-001773, please.") == "case-001773"
    assert case_in("Compare case-000101 with case-000104") == "case-000101"
    assert case_in("How many flows use port 21?") is None


def test_the_brief_names_the_case_the_answer_fields_and_which_results_make_it_complete(flow_db):
    """In the first evaluation run the model answered before it had used every required tool: it was never told they
    were required. The brief states the requirement, not when to use a tool."""
    flows = FlowQuery(flow_db, 2.0)
    text = brief("full_investigation", "case-000101", flows)
    assert text.startswith("Category: full_investigation")
    assert "Case: case-000101 (in the flow table)" in text and "decision" in text
    assert ("A benign or attack decision is complete only if each of these tools has given a successful result in "
            "this investigation: query_flows, inspect_traffic, run_detector, explain_prediction, retrieve_knowledge; "
            "otherwise the investigation is reported incomplete.") in text
    assert "complete only if each of these tools has given a successful result in this investigation: query_flows;" \
        in brief("flow_query", None, flows)
    assert "complete only if" not in brief("unsupported_query", None, flows)
    assert "accepted" not in text


def test_the_brief_says_when_the_case_is_missing_or_not_given(flow_db):
    flows = FlowQuery(flow_db, 2.0)
    assert "case-999999 is not in the flow table" in brief("traffic_comparison", "case-999999", flows)
    assert "Target flow: not yet selected." in brief("traffic_comparison", None, flows)
    assert "Case" not in brief("flow_query", None, flows)
