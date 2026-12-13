"""The incident report (spec 6.6): a Markdown rendering of one assessment, its evidence and its sources.

Everything in the report comes from the assessment, the evidence or the corpus, plus fixed template text: the report
never adds a claim of its own. Next steps are standard guidance per decision, labelled as such.
"""
import json

from agent.observations import fmt, summarise

NEXT_STEPS: dict[str, list[tuple[str, str | None]]] = {
    "syn_flood": [
        ("Enable SYN cookies on the targeted server, so half-open connections stop holding backlog state.",
         "RFC4987-04"),
        ("Filter the flood at the network boundary by blocking the sending addresses or the targeted port.",
         "MITRE-T1499.001-02"),
    ],
    "port_scan": [
        ("Check which of the probed ports answered: an open port is a service an attacker can now target.",
         "NMAP-03"),
        ("Close ports and services that are not needed, and let network intrusion prevention block further scans.",
         "MITRE-T1046-02"),
    ],
    "ftp_bruteforce": [
        ("Review the FTP server log for repeated failed logins (reply 530, not logged in) from this source.",
         "RFC959-04"),
        ("Apply an account lockout policy after a set number of failed logins.", "MITRE-T1110.001-03"),
    ],
    "benign": [
        ("No response is needed beyond normal monitoring.", None),
    ],
    "insufficient_evidence": [
        ("Collect the other connection records from this source and compare their connection states.", "ZEEK-01"),
        ("Rerun the investigation once the missing or failed evidence is available.", None),
    ],
}

_SECTION_TITLES = {"observed_behaviour": "Observed behaviour", "model_evidence": "Model evidence",
                   "security_interpretation": "Security interpretation", "uncertainty": "Uncertainty"}


def _text(value) -> str:
    """Model-written text, shown as text: no raw HTML, one line."""
    return " ".join(str(value).replace("<", "&lt;").split())


def _cell(value) -> str:
    return _text(value).replace("|", "\\|")


def _claim_line(claim: dict, unsupported: bool) -> str:
    refs = [f"[{e}]" for e in claim.get("evidence_ids", [])] + [f"[{p}]" for p in claim.get("passage_ids", [])]
    prefix = "**UNSUPPORTED:** " if unsupported else ""
    return f"- {prefix}{_text(claim['claim'])} {' '.join(refs)}".rstrip()


def _claims(section: str, claims: list[dict], unsupported: set) -> list[str]:
    if not claims:
        return ["_No claims._"]
    return [_claim_line(c, (section, i) in unsupported) for i, c in enumerate(claims)]


def _detector(det: dict | None) -> list[str]:
    if det is None:
        return ["No detector result: the detector was unavailable, failed, or was not run."]
    scores = ", ".join(f"{cls} {fmt(score)}" for cls, score in det["class_scores"].items())
    return [f"- Predicted class: {det['predicted_class']} [{det['evidence_id']}]",
            f"- Class scores (probability): {scores}",
            f"- Margin over the runner-up ({det['runner_up']}): {fmt(det['margin'])}"
            + (" (LOW MARGIN)" if det["low_margin"] else ""),
            f"- Detector model: {det['model_id']}"]


def _evidence_table(evidence: dict) -> list[str]:
    rows = ["| ID | Tool | Caller | Arguments | Status | Summary |", "|---|---|---|---|---|---|"]
    for eid, ev in evidence.items():
        summary = summarise(ev.tool, ev.result) if ev.status == "ok" else f"failed: {ev.error}"
        args = json.dumps(ev.arguments, sort_keys=True)
        rows.append(f"| {eid} | {ev.tool} | {ev.caller} | {_cell(args)} | {ev.status} | {_cell(summary)} |")
    return rows if evidence else ["_No tool was run._"]


def _source_line(pid: str, passages: dict) -> str:
    p = passages.get(pid)
    if p is None:
        return f"- [{pid}] (not in the corpus)"
    return f"- [{pid}] {p['source']['title']} ({p['source']['organisation']}): {p['source']['url']}"


def render_report(assessment: dict, evidence: dict, passages: dict, trace_path: str) -> str:
    j = assessment["justification"]
    validation = assessment.get("validation") or {"status": "not run", "errors": [], "warnings": [], "unsupported": []}
    unsupported = {tuple(u) for u in validation.get("unsupported", [])}
    used = assessment.get("budgets_used", {})
    me = j["model_evidence"]

    out = [f"# Incident report: {assessment['case_id']}", "",
           f"Investigation {assessment['investigation_id']}, configuration {assessment['config']}.", "",
           "## Assessment", "",
           f"- **Decision:** {assessment['decision']}",
           f"- **Certainty:** {assessment['certainty']} ({_text(assessment['certainty_reason'])})",
           f"- **Status:** {assessment['status']}"
           + (f" (stop reason: {assessment['stop_reason']})" if assessment.get("stop_reason") else ""),
           f"- **Written by:** {assessment['authored_by']}",
           f"- **Validation:** {validation['status']}"]
    if used:
        out.append(f"- **Budgets used:** {used['tool_calls']} tool calls, {used['model_calls']} model calls, "
                   f"{used['completion_tokens']} generated tokens, {fmt(used['seconds'])} s")
    out += ["", "## Classifier output (not the certainty of this assessment)", "", *_detector(assessment["detector"]),
            "", "## Evidence", "", *_evidence_table(evidence), "", "## Justification", ""]
    for section in ("observed_behaviour", "model_evidence", "security_interpretation", "uncertainty"):
        out += [f"### {_SECTION_TITLES[section]}", ""]
        if section == "model_evidence":
            out += [f"Explained class: {me['explained_class'] or 'none'}; output scale: {me['output_scale']}.", ""]
            out += _claims(section, me["claims"], unsupported)
        else:
            out += _claims(section, j[section], unsupported)
        out.append("")

    cited = []
    for section in ("observed_behaviour", "security_interpretation", "uncertainty"):
        for claim in j[section]:
            cited += [p for p in claim.get("passage_ids", []) if p not in cited]
    out += ["## Sources", "", *([_source_line(p, passages) for p in cited] or ["_No passage was cited._"]), ""]

    out += ["## Validation", ""]
    for kind in ("errors", "warnings"):
        issues = validation.get(kind, [])
        out.append(f"- {kind.capitalize()}:" + (" none" if not issues else ""))
        for e in issues:
            where = f" ({e['section']} claim {e['index']})" if e.get("section") else ""
            out.append(f"  - check {e['check']}{where}: {_text(e['message'])}")
    out.append("")

    out += ["## Next steps", "", "_Standard guidance for this decision, not findings about this case._", ""]
    for text, pid in NEXT_STEPS[assessment["decision"]]:
        if pid is None:
            out.append(f"- {text}")
        else:
            p = passages.get(pid)
            source = f" ({p['source']['title']}: {p['source']['url']})" if p else ""
            out.append(f"- {text} [{pid}]{source}")
    out += ["", "## Rerun", "", f"`{assessment['rerun']}`", "", f"Trace: `{trace_path}`", ""]
    return "\n".join(out)
