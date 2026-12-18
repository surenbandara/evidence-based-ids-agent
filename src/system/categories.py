"""Query categories: what kind of request an investigation answers, which tools must succeed for it, and which
answer it gives.

The model names the category in its first reply (or the caller fixes it). The case is read from the question by the
harness (case-NNNNNN), not from the model, and looked up in the flow table. The harness then sends the model a short
brief: the required tools, the case and what the answer holds.
"""
import re
from dataclasses import dataclass

from system.detector_tool import TOOL_NAME as DETECTOR
from system.explain_tool import TOOL_NAME as EXPLAIN
from system.inspect_tool import TOOL_NAME as INSPECT
from system.knowledge_tool import TOOL_NAME as KNOWLEDGE
from system.query_tool import TOOL_NAME as QUERY


@dataclass(frozen=True)
class Category:
    name: str
    needs_case: bool
    required_tools: tuple[str, ...]   # each must succeed at least once for a completed investigation
    answer: str                       # what the answer holds, as the model is told


_CLAIMS = ('findings: up to 5 {"claim", "evidence_ids", "source_citations"} (source_citations: '
           '{"evidence_id", "passage_id"} of retrieved passages, or [])')
_COMMON = 'limitations, missing_evidence (what you could not obtain), answer (a short answer to the question)'
CATEGORIES: dict[str, Category] = {c.name: c for c in (
    Category("full_investigation", True, (QUERY, INSPECT, DETECTOR, EXPLAIN, KNOWLEDGE),
             'assessment: model_prediction {"predicted_class", "score", "evidence_ids"}, observed_behaviour (claims '
             'citing inspect_traffic), model_explanation (claims citing explain_prediction), '
             'scientific_justification (claims with source_citations), conflicting_evidence, '
             'alternative_explanations, decision (benign, attack or insufficient_evidence), suspected_class (an '
             'attack class, or null unless the decision is attack), severity (none, low, medium, high), uncertainty, '
             'recommended_response; then ' + _COMMON),
    Category("traffic_comparison", True, (QUERY, INSPECT), f"{_CLAIMS}; {_COMMON}"),
    Category("prediction_explanation", True, (QUERY, DETECTOR, EXPLAIN),
             f'model_prediction {{"predicted_class", "score", "evidence_ids"}}; {_CLAIMS}; {_COMMON}'),
    Category("evidence_summary", True, (QUERY, DETECTOR, EXPLAIN, INSPECT),
             f'model_prediction {{"predicted_class", "score", "evidence_ids"}}; {_CLAIMS}; {_COMMON}'),
    Category("security_knowledge", False, (KNOWLEDGE,), f"{_CLAIMS}; {_COMMON}"),
    Category("flow_query", False, (QUERY,), f"{_CLAIMS}; {_COMMON}"),
    Category("unsupported_query", False, (), "limitations (why the tools cannot answer it), answer"),
)}
CATEGORY_NAMES = tuple(CATEGORIES)
_CASE = re.compile(r"case-\d{6}", re.IGNORECASE)


def case_in(question: str) -> str | None:
    """The first case ID the question names (case-NNNNNN), or None."""
    m = _CASE.search(question)
    return m.group(0).lower() if m else None


def brief(category: str, case_id: str | None, flows) -> str:
    """What the model is told once the category is known."""
    c = CATEGORIES[category]
    lines = [f"Category: {category}.",
             f"Required tools: {', '.join(c.required_tools)}." if c.required_tools else "Required tools: none."]
    if c.needs_case:
        if case_id is None:
            lines.append("Case: this category needs a case ID (case-NNNNNN) and the question gives none; say so in "
                         "missing_evidence.")
        elif flows.matching_ids(f"flow_id = '{case_id}'"):
            lines.append(f"Case: {case_id} (in the flow table).")
        else:
            lines.append(f"Case: {case_id} is not in the flow table, so there is no evidence about it; say so in "
                         "missing_evidence" + (" and decide insufficient_evidence." if category == "full_investigation"
                                               else "."))
    lines.append(f"Your answer holds: {c.answer}.")
    lines.append("Every claim cites the event IDs of the successful tool results it rests on.")
    return "\n".join(lines)
