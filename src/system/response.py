"""The structured answer: what the model writes for each query category (a JSON schema, which also becomes the
grammar of its final reply), and the response envelope the harness puts around it.

The model writes the content: the claims with their evidence IDs, and, for a full investigation, the assessment.
The harness writes everything it knows better: the investigation ID, the case, the category, the execution status,
and each knowledge citation's document details, copied from the retrieval result the citation points to. A citation
that matches no retrieval is left as written, for the validator to report; nothing is invented. Our passages carry no
section, page or paragraph numbers, so those are null and the stable passage_id identifies the paragraph.

Lengths and counts are bounded in the schema: output tokens are the slowest part of a model call on a CPU.
"""
import copy

from system.categories import CATEGORIES
from detector.config import CLASSES

ATTACK_CLASSES = tuple(c for c in CLASSES if c != "benign")
# At most 200 characters per text: llama.cpp crashes on longer length limits (see the agent tests). The answer
# has no limit of its own; the reply's max_tokens bounds it.
CLAIM_CHARS, TEXT_CHARS, CLAIMS = 200, 200, 4
_EV = {"type": "string", "pattern": "^EV-[0-9]{4}$"}
_EVIDENCE = {"type": "array", "items": _EV, "maxItems": 4}
_TEXTS = {"type": "array", "items": {"type": "string", "maxLength": TEXT_CHARS}, "maxItems": 3}
_CITATION_FIELDS = ("document_id", "document_title", "organisation", "source_url", "section", "page", "paragraph_id")


def _object(properties: dict, required: list | None = None) -> dict:
    return {"type": "object", "properties": properties, "required": required or list(properties),
            "additionalProperties": False}


def _citation(enriched: bool) -> dict:
    base = {"evidence_id": _EV, "passage_id": {"type": "string", "maxLength": 40}}
    if not enriched:
        return _object(base)
    extra = {name: {"type": ["string", "integer", "null"]} for name in _CITATION_FIELDS}
    return _object({**base, **extra}, required=list(base))


def _claim(cited: bool, enriched: bool = False) -> dict:
    props = {"claim": {"type": "string", "maxLength": CLAIM_CHARS}, "evidence_ids": _EVIDENCE}
    if cited:
        props["source_citations"] = {"type": "array", "items": _citation(enriched), "maxItems": 3}
    return _object(props)


def _claims(cited: bool, enriched: bool, n: int = CLAIMS) -> dict:
    return {"type": "array", "items": _claim(cited, enriched), "maxItems": n}


_PREDICTION = _object({"predicted_class": {"enum": list(CLASSES)}, "score": {"type": "number"},
                       "evidence_ids": _EVIDENCE})


def _assessment(enriched: bool) -> dict:
    """In the order the model writes it: the evidence first, the decision after."""
    return _object({
        "model_prediction": {"anyOf": [_PREDICTION, {"type": "null"}]},
        "observed_behaviour": _claims(False, enriched),
        "model_explanation": _claims(False, enriched),
        "scientific_justification": _claims(True, enriched, 3),
        "conflicting_evidence": _TEXTS,
        "alternative_explanations": _TEXTS,
        "decision": {"enum": ["benign", "attack", "insufficient_evidence"]},
        "suspected_class": {"enum": [*ATTACK_CLASSES, None]},
        "severity": {"enum": ["none", "low", "medium", "high"]},
        "uncertainty": {"type": "string", "maxLength": TEXT_CHARS},
        "recommended_response": {"type": "string", "maxLength": TEXT_CHARS},
    })


def _body(category: str, enriched: bool) -> dict:
    props: dict = {}
    if category == "full_investigation":
        props["assessment"] = _assessment(enriched)
    elif category != "unsupported_query":
        if category in ("prediction_explanation", "evidence_summary"):
            props["model_prediction"] = {"anyOf": [_PREDICTION, {"type": "null"}]}
        props["findings"] = _claims(True, enriched, 5)
    props["limitations"] = _TEXTS
    if category != "unsupported_query":
        props["missing_evidence"] = _TEXTS
    props["answer"] = {"type": "string", "minLength": 1}
    return _object(props)


def answer_schema(category: str) -> dict:
    """The args of the model's answer for this category; the grammar of its final reply."""
    CATEGORIES[category]  # an unknown category fails here
    return _body(category, enriched=False)


def enriched_schema(category: str) -> dict:
    """The response envelope after the harness has added its fields: what the validator checks."""
    body = _body(category, enriched=True)
    props = {"investigation_id": {"type": "string"}, "case_id": {"type": ["string", "null"]},
             "query_category": {"const": category}, "status": {"enum": ["completed", "incomplete", "failed"]},
             "answer": {"type": ["string", "null"]},
             "assessment": body["properties"].get("assessment", {"type": "null"}),
             "findings": body["properties"].get("findings", {"type": "array", "maxItems": 0}),
             "limitations": body["properties"]["limitations"],
             "missing_evidence": body["properties"].get("missing_evidence", _TEXTS)}
    if "model_prediction" in body["properties"]:
        props["model_prediction"] = body["properties"]["model_prediction"]
    if category == "full_investigation":
        props["assessment"] = {"anyOf": [props["assessment"], {"type": "null"}]}
    return _object(props)


def _passages(events: list[dict]) -> dict[tuple[str, str], dict]:
    """(evidence ID, passage ID) -> the passage, for every successful retrieval."""
    return {(e["event_id"], p["passage_id"]): p for e in events
            if e["kind"] == "tool" and e["name"] == "retrieve_knowledge" and e["status"] == "ok"
            for p in e["result"] or []}


def _enrich(citation: dict, passages: dict) -> dict:
    passage = passages.get((citation.get("evidence_id"), citation.get("passage_id")))
    if passage is None:
        return dict(citation)
    return {"evidence_id": citation["evidence_id"], "passage_id": citation["passage_id"],
            "document_id": passage.get("document_id"), "document_title": passage.get("title"),
            "organisation": passage.get("organisation"), "source_url": passage.get("url"),
            "section": None, "page": None, "paragraph_id": None}


def _with_sources(claims: list[dict], passages: dict) -> list[dict]:
    out = []
    for claim in claims or []:
        claim = dict(claim)
        if "source_citations" in claim:
            claim["source_citations"] = [_enrich(c, passages) for c in claim["source_citations"]]
        out.append(claim)
    return out


_ASSESSMENT_ORDER = ("decision", "suspected_class", "severity", "model_prediction", "observed_behaviour",
                     "model_explanation", "scientific_justification", "alternative_explanations",
                     "conflicting_evidence", "uncertainty", "recommended_response")


def build_response(investigation_id: str, case_id: str | None, category: str, status: str, body: dict | None,
                   events: list[dict], reason: str | None = None) -> dict:
    """The response envelope: the harness's fields, then the model's answer with its citations completed."""
    out = {"investigation_id": investigation_id, "case_id": case_id, "query_category": category, "status": status,
           "answer": None, "assessment": None, "findings": [], "limitations": [], "missing_evidence": []}
    if body is None:
        out["limitations"] = [f"No answer: {reason}" if reason else "No answer."]
        return out
    body = copy.deepcopy(body)
    passages = _passages(events)
    out["answer"] = body.get("answer")
    if isinstance(body.get("assessment"), dict):
        a = body["assessment"]
        a["scientific_justification"] = _with_sources(a.get("scientific_justification"), passages)
        out["assessment"] = {k: a[k] for k in _ASSESSMENT_ORDER if k in a} | {k: v for k, v in a.items()
                                                                              if k not in _ASSESSMENT_ORDER}
    out["findings"] = _with_sources(body.get("findings"), passages)
    if "model_prediction" in body:
        out["model_prediction"] = body["model_prediction"]
    out["limitations"] = body.get("limitations", [])
    out["missing_evidence"] = body.get("missing_evidence", [])
    return out
