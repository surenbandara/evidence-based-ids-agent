"""The evidence validator: deterministic checks of a structured response against the investigation's own trace,
run after the model has answered. It never calls the model.

- schema_validation: the response against its category's schema (system.response.enriched_schema).
- tool_validation: the category's required tools against the tools that succeeded in this investigation.
- evidence_validation: every cited evidence ID must be a successful tool result (not a guide text, not a failed
  call) of this investigation; claims without evidence are named.
- source_validation: every knowledge citation must point to a retrieve_knowledge result of this investigation that
  returned that passage, and any document details must equal the retrieval's.
- structural_validation: the category's rules: each section cites its kind of evidence about the case, the quoted
  detector output equals the real one, the decision agrees with the suspected class and severity, and a benign or
  attack decision needs every required tool.
- factual_review: not evaluated here. Passing these checks says the answer is built from real evidence, not that
  its claims are true; that is reviewed by hand.

A response with decision insufficient_evidence can be structurally valid while the investigation is not complete.
"""
import jsonschema

from system.categories import CATEGORIES
from system.response import ATTACK_CLASSES, enriched_schema

EVIDENCE_TOOLS = ("query_flows", "inspect_traffic", "run_detector", "explain_prediction", "retrieve_knowledge")
_DETAILS = {"document_id": "document_id", "document_title": "title", "organisation": "organisation",
            "source_url": "url"}


def investigation_of(event: dict) -> str:
    return f"INV-{event['session_id']}-{event['turn']:03d}"


def _flows(event: dict) -> set[str]:
    """The flows a tool result is about."""
    result = event.get("result")
    if event["name"] == "query_flows":
        return {f["flow_id"] for f in (result or {}).get("flows", [])}
    return {r["flow_id"] for r in result or [] if isinstance(r, dict) and "flow_id" in r}


def _claims(response: dict) -> list[tuple[str, dict]]:
    """Every claim of the response with where it is."""
    out = [(f"findings[{i}]", c) for i, c in enumerate(response.get("findings") or [])]
    out += [(f"model_explanation[{i}]", c) for i, c in enumerate(response.get("model_explanation") or [])]
    a = response.get("assessment") or {}
    for section in ("observed_behaviour", "model_explanation", "scientific_justification"):
        out += [(f"assessment.{section}[{i}]", c) for i, c in enumerate(a.get(section) or [])]
    return out


def _predictions(response: dict) -> list[tuple[str, dict]]:
    found = [("model_prediction", response.get("model_prediction")),
             ("assessment.model_prediction", (response.get("assessment") or {}).get("model_prediction"))]
    return [(at, p) for at, p in found if isinstance(p, dict)]


def _leaves(error):
    """The errors that say what is wrong: inside "X or null", the errors of X, not "is not null"."""
    if error.validator == "anyOf" and error.context:
        real = [c for c in error.context if not (c.validator == "type" and c.validator_value == "null")]
        if real:
            for c in real:
                yield from _leaves(c)
            return
    yield error


def _schema(response: dict) -> dict:
    category = response.get("query_category")
    if category not in CATEGORIES:
        return {"passed": False, "errors": [f"unknown query_category {category!r}"]}
    if response.get("status") == "failed":
        ok = response.get("answer") is None and response.get("investigation_id")
        return {"passed": bool(ok), "errors": [] if ok else ["a failed investigation has no answer"]}
    validator = jsonschema.Draft202012Validator(enriched_schema(category))
    leaves = [leaf for e in validator.iter_errors(response) for leaf in _leaves(e)]
    errors = [f"{'.'.join(str(p) for p in e.absolute_path) or '(response)'}: {e.message}"
              for e in sorted(leaves, key=lambda e: [str(p) for p in e.absolute_path])]
    return {"passed": not errors, "errors": errors[:20]}


def _resolve(evidence_id, events: dict[str, dict], inv: str) -> str | None:
    """None if the ID is evidence of this investigation, else why not."""
    e = events.get(evidence_id)
    if e is None or investigation_of(e) != inv:
        return "not in this investigation"
    if e["kind"] != "tool":
        return "a model reply, not evidence"
    if e["name"] not in EVIDENCE_TOOLS:
        return "not an original evidence-producing tool; cite its source event"
    if e["status"] != "ok":
        return "a failed call"
    return None


def validate(response: dict, events: list[dict]) -> dict:
    inv, category = response.get("investigation_id"), response.get("query_category")
    events = [e for e in events if investigation_of(e) == inv]
    by_id = {e["event_id"]: e for e in events}
    ok_tools = [e for e in events if e["kind"] == "tool" and e["status"] == "ok" and e["name"] in EVIDENCE_TOOLS]
    failed = response.get("status") == "failed"

    required = list(CATEGORIES[category].required_tools) if category in CATEGORIES else []
    needs_case = category in CATEGORIES and CATEGORIES[category].needs_case
    target = response.get("case_id")
    scoped = [e for e in ok_tools if (e["name"] != "retrieve_knowledge" or e["result"])
              and (not needs_case or e["name"] == "retrieve_knowledge"
                   or (target is not None and target in _flows(e)))]
    completed = list(dict.fromkeys(e["name"] for e in scoped))
    missing = [t for t in required if t not in completed]
    tools = {"required_tools": required, "completed_tools": completed, "missing_tools": missing,
             "passed": not missing and not failed and (not needs_case or target is not None)}

    references = [(f"{at}.evidence_ids", i) for at, c in _claims(response) for i in c.get("evidence_ids") or []]
    references += [(f"{at}.evidence_ids", i) for at, p in _predictions(response) for i in p.get("evidence_ids") or []]
    citations = [(f"{at}.source_citations[{j}]", s) for at, c in _claims(response)
                 for j, s in enumerate(c.get("source_citations") or [])]
    references += [(f"{at}.evidence_id", s.get("evidence_id")) for at, s in citations]
    unresolved = [{"evidence_id": i, "at": at, "reason": why} for at, i in references
                  if (why := _resolve(i, by_id, inv))]
    bare = [at for at, c in _claims(response) if not c.get("evidence_ids")]
    total = len(references)
    evidence = {"total_references": total, "resolved_references": total - len(unresolved),
                "unresolved_references": unresolved, "findings_without_evidence": bare,
                "resolution_rate": (total - len(unresolved)) / total if total else None,
                "passed": not unresolved and not bare}

    bad_sources = []
    for at, s in citations:
        e = by_id.get(s.get("evidence_id"))
        why = None
        if e is None or _resolve(s.get("evidence_id"), by_id, inv) or e["name"] != "retrieve_knowledge":
            why = f"{s.get('evidence_id')} is not a retrieve_knowledge result"
        else:
            passage = next((p for p in e["result"] if p["passage_id"] == s.get("passage_id")), None)
            if passage is None:
                why = f"{s['evidence_id']} did not return {s.get('passage_id')}"
            else:
                for field, key in _DETAILS.items():
                    if field in s and s[field] != passage.get(key):
                        why = f"{field} differs from the retrieval"
                        break
                for field in ("section", "page", "paragraph_id"):
                    if s.get(field) is not None:
                        why = f"{field} is not in the retrieval (our passages have none)"
        if why:
            bad_sources.append({"evidence_id": s.get("evidence_id"), "passage_id": s.get("passage_id"), "at": at,
                                "reason": why})
    sources = {"total_citations": len(citations), "resolved_citations": len(citations) - len(bad_sources),
               "unresolved_citations": bad_sources, "passed": not bad_sources}

    errors = [] if failed else _structure(response, by_id, inv, missing)
    structure = {"passed": not errors, "errors": errors}
    schema = _schema(response)
    return {"investigation_id": inv, "query_category": category, "status": response.get("status"),
            "schema_validation": schema, "tool_validation": tools, "evidence_validation": evidence,
            "source_validation": sources, "structural_validation": structure,
            "factual_review": {"status": "not_evaluated",
                               "note": "these checks show the answer is built from real evidence of this "
                                       "investigation, not that its claims are true; claims are reviewed by hand"},
            "structurally_valid": schema["passed"] and evidence["passed"] and sources["passed"] and structure["passed"],
            "complete": tools["passed"] and response.get("status") == "completed" and schema["passed"]
                        and evidence["passed"] and sources["passed"] and structure["passed"]}


def _cited(claim: dict, by_id: dict, inv: str) -> list[dict]:
    return [by_id[i] for i in claim.get("evidence_ids") or [] if not _resolve(i, by_id, inv)]


def shap_errors(response: dict, by_id: dict, inv: str) -> list[str]:
    """Match each selected SHAP feature against the cited explanation for the selected flow."""
    category = response.get("query_category")
    if category not in ("full_investigation", "prediction_explanation", "evidence_summary"):
        return []
    a = response.get("assessment") or response
    target = response.get("case_id")
    claims = a.get("model_explanation") or []
    pred = a.get("model_prediction")
    definitive = (a.get("decision") in ("attack", "benign") if category == "full_investigation"
                  else response.get("status") == "completed")
    errors = []
    if definitive and not isinstance(pred, dict):
        errors.append("a complete prediction requires model_prediction")
    if definitive and not claims:
        errors.append("model_explanation requires actual signed TreeSHAP contributions")
    valid_features = set()
    selected_rows = []
    for i, c in enumerate(claims):
        at = f"model_explanation[{i}]"
        runs = [e for e in _cited(c, by_id, inv) if e["name"] == "explain_prediction"]
        rows = [r for e in runs for r in e["result"] if target is not None and r.get("flow_id") == target]
        match = next(((r, f) for r in rows for f in r.get("all_features", r.get("features", []))
                      if f.get("feature") == c.get("feature")), None)
        if match is None:
            errors.append(f"{at}: feature not found in cited TreeSHAP for target")
            continue
        row, f = match
        signed = f["shap"]
        direction = "towards" if signed > 0 else "away" if signed < 0 else "neutral"
        actual = c.get("shap")
        if type(actual) not in (int, float) or abs(actual - signed) > 0.00005:
            errors.append(f"{at}: SHAP value does not match cited result")
        if c.get("value") != f.get("value"):
            errors.append(f"{at}: observed value does not match cited result")
        if c.get("direction") != direction:
            errors.append(f"{at}: SHAP direction does not match sign")
        if category in ("full_investigation", "evidence_summary"):
            inspections = [r for e in _cited(c, by_id, inv) if e["name"] == "inspect_traffic"
                           for r in e["result"] if r.get("flow_id") == target]
            if not any(f["feature"] in r and r[f["feature"]] == f.get("value") for r in inspections):
                errors.append(f"{at}: cite inspection confirming the same observed feature value")
        if isinstance(pred, dict) and (row.get("class") != pred.get("predicted_class")
                                       or abs(row.get("score", 0) - (pred.get("score") or 0)) > 0.005):
            errors.append(f"{at}: TreeSHAP explains a different prediction")
        if c.get("feature") in valid_features:
            errors.append(f"{at}: duplicate feature")
        valid_features.add(c.get("feature"))
        selected_rows.append(row)
    if definitive and selected_rows:
        features = selected_rows[0].get("features", [])
        if features:
            strongest = max(features, key=lambda f: abs(f["shap"]))
            if strongest["feature"] not in valid_features:
                errors.append("model_explanation omits strongest absolute SHAP feature")
            opposite = [f for f in features if f["shap"] * strongest["shap"] < 0]
            if opposite and max(opposite, key=lambda f: abs(f["shap"]))["feature"] not in valid_features:
                errors.append("model_explanation omits strongest available opposite-sign contribution")
    return errors


def _structure(response: dict, by_id: dict, inv: str, missing: list[str]) -> list[str]:
    errors = shap_errors(response, by_id, inv)
    case = response.get("case_id")
    for at, p in _predictions(response):
        runs = [e for e in _cited(p, by_id, inv) if e["name"] == "run_detector"]
        if not runs:
            errors.append(f"{at} cites no run_detector result")
            continue
        rows = [r for r in runs[0]["result"] if case is None or r["flow_id"] == case]
        if not rows:
            errors.append(f"{at} cites {runs[0]['event_id']}, which does not cover {case}")
            continue
        scores = {k: v for k, v in rows[0].items() if k != "flow_id"}
        top = max(scores, key=scores.get)
        if p.get("predicted_class") != top or abs((p.get("score") or 0) - scores[top]) > 0.005:
            errors.append(f"{at} says {p.get('predicted_class')} {p.get('score')}, but {runs[0]['event_id']} gives "
                          f"{rows[0]['flow_id']} {top} {round(scores[top], 4)}")
    a = response.get("assessment")
    if response.get("query_category") == "full_investigation":
        if not isinstance(a, dict):
            return errors + ["a full investigation needs an assessment"]
        decision, suspected, severity = a.get("decision"), a.get("suspected_class"), a.get("severity")
        if decision == "attack" and suspected not in ATTACK_CLASSES:
            errors.append(f"an attack decision with suspected_class {suspected}")
        if decision != "attack" and suspected is not None:
            errors.append(f"a {decision} decision with suspected_class {suspected}")
        if decision == "attack" and severity == "none":
            errors.append("an attack decision with severity none")
        if decision == "benign" and severity in ("medium", "high"):
            errors.append(f"a benign decision with severity {severity}")
        if decision in ("benign", "attack") and case is None:
            errors.append("definitive decision without a selected flow")
        if decision in ("benign", "attack"):
            for section in ("observed_behaviour", "scientific_justification"):
                if not a.get(section):
                    errors.append(f"definitive decision requires {section}")
        if decision in ("benign", "attack") and missing:
            errors.append(f"decision {decision} without {', '.join(missing)}")
        for section, tool in (("observed_behaviour", "inspect_traffic"), ("model_explanation", "explain_prediction")):
            for i, claim in enumerate(a.get(section) or []):
                at = f"assessment.{section}[{i}]"
                cited = [e for e in _cited(claim, by_id, inv) if e["name"] == tool]
                if not cited:
                    errors.append(f"{at} cites no {tool} result")
                elif case is not None:
                    errors += [f"{at} cites {e['event_id']}, which does not cover {case}"
                               for e in cited if case not in _flows(e)]
        for i, claim in enumerate(a.get("scientific_justification") or []):
            if not claim.get("source_citations"):
                errors.append(f"assessment.scientific_justification[{i}] cites no passage")
    return errors
