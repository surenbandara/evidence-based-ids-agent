"""Query categories: what kind of request an investigation answers, which tools must succeed for it, and which
answer it gives.

The model names the category in its first reply (or the caller fixes it). The case is read from the question by the
harness when explicitly given, or resolved from discovered flow IDs. The harness then sends the model a short
brief: the case, what the answer holds and which tools must have given a result for it to be complete (not when to
use them: the model chooses its tools itself). In the first evaluation run the brief did not name them, and the model
answered before using every required tool. Validation checks that they were used.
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
           '{"evidence_id", "passage_id"} only from retrieve_knowledge; [] for other evidence)')
_SHAP = ('model_explanation: up to 3 objects with feature, value, shap (signed number), direction '
         '(towards, away, neutral), claim (interpret why the recorded value affected the predicted class), '
         'evidence_ids (explain_prediction; for full_investigation and evidence_summary also inspect_traffic confirming the feature value). '
         'Include the strongest absolute SHAP feature and strongest opposite-sign feature if present.')
_COMMON = 'limitations, missing_evidence (what you could not obtain), answer (a short answer to the question)'
CATEGORIES: dict[str, Category] = {c.name: c for c in (
    Category("full_investigation", True, (QUERY, INSPECT, DETECTOR, EXPLAIN, KNOWLEDGE),
             'assessment: model_prediction {"predicted_class", "score", "evidence_ids"}, observed_behaviour (claims '
             'citing inspect_traffic), ' + _SHAP + '; '
             'scientific_justification (claims with source_citations), conflicting_evidence, '
             'alternative_explanations, decision (benign, attack or insufficient_evidence), suspected_class (an '
             'attack class, or null unless the decision is attack), severity (none, low, medium, high), uncertainty, '
             'recommended_response; then ' + _COMMON),
    Category("traffic_comparison", True, (QUERY, INSPECT), f"{_CLAIMS}; {_COMMON}"),
    Category("prediction_explanation", True, (QUERY, DETECTOR, EXPLAIN),
             f'model_prediction {{"predicted_class", "score", "evidence_ids"}}; {_SHAP}; {_CLAIMS}; {_COMMON}'),
    Category("evidence_summary", True, (QUERY, DETECTOR, EXPLAIN, INSPECT),
             f'model_prediction {{"predicted_class", "score", "evidence_ids"}}; {_SHAP}; {_CLAIMS}; {_COMMON}'),
    Category("security_knowledge", False, (KNOWLEDGE,), f"{_CLAIMS}; {_COMMON}"),
    Category("flow_query", False, (QUERY,), f"{_CLAIMS}; {_COMMON}"),
    Category("unsupported_query", False, (), "limitations (why the tools cannot answer it), answer"),
)}
CATEGORY_NAMES = tuple(CATEGORIES)
_CASE = re.compile(r"\bcase-[0-9]{6}\b", re.IGNORECASE)


def cases_in(text: str) -> set[str]:
    """Flow IDs explicitly named in text."""
    return {m.group(0).lower() for m in _CASE.finditer(text)}


def case_in(question: str) -> str | None:
    """The first valid flow ID the question names, or None."""
    m = _CASE.search(question)
    return m.group(0).lower() if m else None


def brief(category: str, case_id: str | None, flows) -> str:
    """What the model is told once the category is known."""
    c = CATEGORIES[category]
    lines = [f"Category: {category}."]
    if c.needs_case:
        if case_id is None:
            lines.append("Target flow: not yet selected. Discover a matching candidate, classify if needed, then query its real ID alone.")
        elif flows.matching_ids(f"flow_id = '{case_id}'"):
            lines.append(f"Case: {case_id} (in the flow table).")
        else:
            lines.append(f"Case: {case_id} is not in the flow table, so there is no evidence about it; say so in "
                         "missing_evidence" + (" and decide insufficient_evidence." if category == "full_investigation"
                                               else "."))
    lines.append(f"Your answer holds: {c.answer}.")
    if c.required_tools:
        what = "A benign or attack decision is" if category == "full_investigation" else "Your answer is"
        lines.append(f"{what} complete only if each of these tools has given a successful result in this "
                     f"investigation: {', '.join(c.required_tools)}; otherwise the investigation is reported "
                     "incomplete.")
    lines.append("Cite original successful results in evidence_ids. Set source_citations to [] for non-knowledge claims; only cite actual retrieve_knowledge passages.")
    return "\n".join(lines)
