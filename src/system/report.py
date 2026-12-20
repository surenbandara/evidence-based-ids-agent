"""The readable incident report, rendered from the structured response and its validation without any model call:
the same input always gives the same text. Each claim carries the evidence IDs it cites; each knowledge citation is
numbered and listed under Sources with its passage, document, title, organisation and URL.
"""


def _ids(ids) -> str:
    return " ".join(f"[{i}]" for i in ids or [])


def _claims(title: str, claims, sources: list) -> list[str]:
    if not claims:
        return []
    lines = [f"## {title}"]
    for c in claims:
        refs = []
        for s in c.get("source_citations") or []:
            key = (s.get("evidence_id"), s.get("passage_id"))
            if key not in [(x.get("evidence_id"), x.get("passage_id")) for x in sources]:
                sources.append(s)
            refs.append(f"[source {[(x.get('evidence_id'), x.get('passage_id')) for x in sources].index(key) + 1}]")
        prefix = (f"**{c['feature']}** = {c.get('value')}, SHAP {c.get('shap'):+g} "
                  f"({c.get('direction')}): " if "feature" in c and isinstance(c.get("shap"), (int, float)) else "")
        lines.append(" ".join(part for part in (f"- {prefix}{c.get('claim', '')}", _ids(c.get("evidence_ids")), *refs)
                              if part))
    return lines + [""]


def _texts(title: str, items) -> list[str]:
    if not items:
        return []
    items = [items] if isinstance(items, str) else items
    return [f"## {title}", *(f"- {t}" for t in items), ""]


def _source(n: int, s: dict) -> str:
    if "document_title" not in s:
        return f"{n}. {s.get('passage_id')} (not found in {s.get('evidence_id')})"
    doc = f" (document {s['document_id']})" if s.get("document_id") else ""
    return (f"{n}. {s['passage_id']}{doc}: {s['document_title']}, {s.get('organisation')}. {s.get('source_url')} "
            f"(retrieved in {s['evidence_id']})")


def _prediction(p) -> list[str]:
    if not isinstance(p, dict):
        return []
    return [f"**Detector:** {p.get('predicted_class')}, score {p.get('score')} {_ids(p.get('evidence_ids'))}".rstrip(),
            ""]


def _yes(flag) -> str:
    return "yes" if flag else "no"


def render(question: str, response: dict, validation: dict, resources: dict) -> str:
    a = response.get("assessment") or {}
    head = (f"**Case:** {response.get('case_id') or '-'} · **Category:** {response.get('query_category')} · "
            f"**Status:** {response.get('status')}")
    if a:
        suspected = f" ({a['suspected_class']})" if a.get("suspected_class") else ""
        head += f" · **Decision:** {a.get('decision')}{suspected}, severity {a.get('severity')}"
    lines = [f"# Investigation {response.get('investigation_id')}", "", f"**Question:** {question}", "", head, "",
             "## Answer", response.get("answer") or "(no answer)", ""]
    sources: list[dict] = []
    lines += _prediction(a.get("model_prediction") or response.get("model_prediction"))
    lines += _claims("Observed behaviour", a.get("observed_behaviour"), sources)
    lines += _claims("Model explanation (TreeSHAP)", a.get("model_explanation") or response.get("model_explanation"), sources)
    lines += _claims("Scientific justification", a.get("scientific_justification"), sources)
    lines += _claims("Findings", response.get("findings"), sources)
    lines += _texts("Conflicting evidence", a.get("conflicting_evidence"))
    lines += _texts("Alternative explanations", a.get("alternative_explanations"))
    lines += _texts("Uncertainty", a.get("uncertainty"))
    lines += _texts("Recommended response", a.get("recommended_response"))
    lines += _texts("Limitations", response.get("limitations"))
    lines += _texts("Missing evidence", response.get("missing_evidence"))
    if sources:
        lines += ["## Sources", *(_source(n, s) for n, s in enumerate(sources, start=1)), ""]
    t, e, s, st = (validation[k] for k in ("tool_validation", "evidence_validation", "source_validation",
                                           "structural_validation"))
    lines += ["## Validation",
              f"Structurally valid: {_yes(validation['structurally_valid'])} · Complete: {_yes(validation['complete'])}",
              f"- Schema: {_yes(validation['schema_validation']['passed'])}"
              + "".join(f"\n  - {err}" for err in validation["schema_validation"]["errors"]),
              f"- Required tools completed: {len(t['required_tools']) - len(t['missing_tools'])}/"
              f"{len(t['required_tools'])}" + (f" (missing: {', '.join(t['missing_tools'])})" if t["missing_tools"]
                                               else ""),
              f"- Evidence references resolved: {e['resolved_references']}/{e['total_references']}"
              + "".join(f"\n  - {u['evidence_id']} at {u['at']}: {u['reason']}" for u in e["unresolved_references"])
              + "".join(f"\n  - no evidence: {at}" for at in e["findings_without_evidence"]),
              f"- Source citations resolved: {s['resolved_citations']}/{s['total_citations']}"
              + "".join(f"\n  - {u['passage_id']} at {u['at']}: {u['reason']}" for u in s["unresolved_citations"]),
              f"- Structure: {_yes(st['passed'])}" + "".join(f"\n  - {err}" for err in st["errors"]),
              "- Factual review: not evaluated (structural checks do not establish that claims are true)", ""]
    r = resources
    lines += ["## Resources",
              f"{r['seconds']:.1f} s, {r['model_calls']} model calls, {r['tool_calls']} tool calls, "
              f"{r['tokens_in']} tokens in / {r['tokens_out']} out (system prompt: {r['system_prompt']})", ""]
    return "\n".join(lines)
