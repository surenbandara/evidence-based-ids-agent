"""Deterministic checks of a final assessment against the evidence the agent actually received (spec 6.5).

No language model takes part. Errors (checks 1-6) make the assessment fail; warnings (7-9) flag weak reasoning.
"""
import re

from agent.schemas import check_assessment_shape

SECTIONS = ("observed_behaviour", "model_evidence", "security_interpretation", "uncertainty")
_NUMBER = re.compile(r"(?<![\w.\-])(-?\d+(?:\.(\d+))?)(?:[eE](-?\d+))?(?![\w])(%?)")


def numbers_in(text: str) -> list[tuple[float, float, bool]]:
    """(value, rounding tolerance, written as a percentage) for each number; identifiers like E3 or T1046 are skipped."""
    out = []
    for m in _NUMBER.finditer(text):
        mantissa, decimals, exponent, pct = m.group(1), m.group(2) or "", m.group(3), m.group(4)
        scale = 10.0 ** int(exponent) if exponent else 1.0
        value = float(mantissa) * scale
        tol = 0.5 * 10.0 ** -len(decimals) * scale
        if pct:
            value, tol = value / 100, tol / 100
        out.append((value, tol, bool(pct)))
    return out


def _values(obj) -> list[float]:
    """Every number in a tool result: numeric leaves (not booleans) and numbers written inside strings."""
    if isinstance(obj, bool) or obj is None:
        return []
    if isinstance(obj, (int, float)):
        return [float(obj)]
    if isinstance(obj, str):
        found = []
        for value, _, pct in numbers_in(obj):
            found += [value, value * 100] if pct else [value]
        return found
    if isinstance(obj, dict):
        return [v for item in obj.values() for v in _values(item)]
    if isinstance(obj, list):
        return [v for item in obj for v in _values(item)]
    return []


def _matches(x: float, tol: float, values: list[float]) -> bool:
    return any(abs(x - v) <= max(0.01 * abs(v), tol) for v in values)


def _number_supported(value: float, tol: float, pct: bool, values: list[float]) -> bool:
    return _matches(value, tol, values) or (pct and _matches(value * 100, tol * 100, values))


def _claims(justification: dict):
    """(section, index, claim) for every claim, in document order."""
    for section in SECTIONS:
        items = justification[section]["claims"] if section == "model_evidence" else justification[section]
        for i, claim in enumerate(items):
            yield section, i, claim


def _num(evidence_id: str) -> int:
    return int(evidence_id[1:]) if evidence_id[1:].isdigit() else 0


def _issue(check: int, message: str, section: str | None = None, index: int | None = None) -> dict:
    return {"check": check, "section": section, "index": index, "message": message}


def validate_assessment(assessment: dict, evidence: dict[str, dict], detector_available: bool) -> dict:
    shape = check_assessment_shape(assessment)
    if shape:
        return {"status": "fail", "errors": [_issue(1, m) for m in shape], "warnings": [], "unsupported": []}
    j = assessment["justification"]
    errors, warnings, unsupported = [], [], set()
    ok = {eid: e for eid, e in evidence.items() if e["status"] == "ok"}

    # Check 2: the detector was consulted, and missing evidence is named under uncertainty.
    if detector_available and not any(e["tool"] == "run_detector" for e in ok.values()):
        errors.append(_issue(2, "run_detector was available but never returned a result"))
    cited_in_uncertainty = {eid for c in j["uncertainty"] for eid in c["evidence_ids"]}
    for tool in sorted({e["tool"] for e in evidence.values()}):
        attempts = [eid for eid, e in evidence.items() if e["tool"] == tool]
        if not any(eid in ok for eid in attempts) and not cited_in_uncertainty & set(attempts):
            errors.append(_issue(2, f"missing evidence not acknowledged: every {tool} call failed "
                                    f"({', '.join(attempts)}) and no uncertainty claim cites one"))

    for section, i, claim in _claims(j):
        ids = claim["evidence_ids"]
        # Check 3: every claim cites evidence that exists; only uncertainty may cite failed calls.
        if not ids:
            errors.append(_issue(3, "claim cites no evidence", section, i))
        for eid in ids:
            if eid not in evidence:
                errors.append(_issue(3, f"{eid} is not evidence from this investigation", section, i))
            elif section != "uncertainty" and eid not in ok:
                errors.append(_issue(3, f"{eid} is a failed call; only uncertainty claims may cite it", section, i))
        # Check 4: numbers come from the cited results.
        values = [v for eid in ids if eid in ok for v in _values(ok[eid]["result"])]
        for value, tol, pct in numbers_in(claim["claim"]):
            if not _number_supported(value, tol, pct, values):
                errors.append(_issue(4, f"number {value:g} is not in the cited results", section, i))
        # Check 5: passages come from a search this claim cites.
        if section == "security_interpretation":
            returned = {p["passage_id"] for eid in ids if eid in ok and ok[eid]["tool"] == "search_knowledge"
                        for p in ok[eid]["result"]["results"]}
            if not claim["passage_ids"]:
                errors.append(_issue(5, "security claim cites no passage", section, i))
            for pid in claim["passage_ids"]:
                if pid not in returned:
                    errors.append(_issue(5, f"passage {pid} was not returned by a search this claim cites", section, i))
        if any(e["check"] in (3, 4, 5) and e["section"] == section and e["index"] == i for e in errors):
            unsupported.add((section, i))

    # Check 6: the explained class matches the SHAP evidence the model-evidence claims cite.
    me = j["model_evidence"]
    cited_shap = [ok[eid]["result"]["explained_class"] for c in me["claims"] for eid in c["evidence_ids"]
                  if eid in ok and ok[eid]["tool"] == "explain_prediction"]
    if (me["explained_class"] is not None and me["explained_class"] not in cited_shap) or \
            any(cls != me["explained_class"] for cls in cited_shap):
        errors.append(_issue(6, f"explained_class {me['explained_class']} does not match the cited SHAP "
                                f"evidence ({', '.join(sorted(set(cited_shap))) or 'none cited'})", "model_evidence"))
        unsupported.update(("model_evidence", i) for i in range(len(me["claims"])))

    # Warnings 7-9: reasoning that the evidence does not back up.
    detector = [(eid, e["result"]) for eid, e in sorted(ok.items(), key=lambda kv: _num(kv[0]))
                if e["tool"] == "run_detector"]
    if detector:
        det_id, det = detector[-1]
        if assessment["decision"] not in (det["predicted_class"], "insufficient_evidence") and \
                det_id not in cited_in_uncertainty:
            warnings.append(_issue(7, f"decision {assessment['decision']} differs from the detector "
                                      f"({det['predicted_class']}) and no uncertainty claim cites {det_id}"))
        failed = any(e["status"] != "ok" for e in evidence.values())
        if (det["low_margin"] or failed) and assessment["certainty"] == "high":
            warnings.append(_issue(8, "certainty is high despite a low detector margin or a failed tool"))
        if det["low_margin"]:
            follow_up = any(
                (e["tool"] == "explain_prediction" and e["result"]["explained_class"] == det["runner_up"]) or
                (e["tool"] == "search_knowledge" and _num(eid) > _num(det_id)) for eid, e in ok.items())
            if not follow_up:
                warnings.append(_issue(9, "low detector margin but no follow-up call (SHAP for the runner-up "
                                          "class or a knowledge search)"))
    elif any(e["status"] != "ok" for e in evidence.values()) and assessment["certainty"] == "high":
        warnings.append(_issue(8, "certainty is high despite a failed tool"))

    status = "fail" if errors else ("pass_with_warnings" if warnings else "pass")
    return {"status": status, "errors": errors, "warnings": warnings,
            "unsupported": [list(u) for u in sorted(unsupported, key=lambda u: (SECTIONS.index(u[0]), u[1]))]}
