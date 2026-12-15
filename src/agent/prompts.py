"""The text the harness sends to the model (spec 6.1, 6.5). Developed on dev cases only (spec 7)."""
import json

_TOOLS = {
    "run_detector": 'run_detector {"case_id"}: the random-forest intrusion detector\'s class scores for this flow. '
                    "Always run it.",
    "inspect_traffic": 'inspect_traffic {"case_id"}: what the flow did (packets, bytes, connection state, TCP flag '
                       "history), compared with benign training traffic.",
    "explain_prediction": 'explain_prediction {"case_id", optional "class", optional "top_k"}: SHAP values showing '
                          "which flow features pushed the detector's score for a class up or down.",
    "search_knowledge": 'search_knowledge {"query", optional "top_k"}: passages from MITRE ATT&CK, RFCs, Nmap and '
                        "Zeek documentation.",
}

_ASSESSMENT_FORMAT = """Assessment format:
{"decision": "...", "certainty": "high|medium|low", "certainty_reason": "...",
 "justification": {
  "observed_behaviour": [{"claim": "...", "evidence_ids": ["E2"]}],
  "model_evidence": {"explained_class": "<class of a cited explain_prediction, or null>", "output_scale": "probability",
                     "claims": [{"claim": "...", "evidence_ids": ["E1"]}]},
  "security_interpretation": [{"claim": "...", "passage_ids": ["..."], "evidence_ids": ["E3"]}],
  "uncertainty": [{"claim": "...", "evidence_ids": ["E1"]}]}}
At most 4 observed_behaviour claims and at most 3 claims in each other section."""

# The worked example: dev case case-000002 (not one of the dev trial cases), with its real tool outputs.
EXAMPLE_CONTEXT = ("E1 run_detector: port_scan 0.993, runner-up syn_flood, margin 0.987. "
                   "E2 inspect_traffic: state REJ, history SrR, 44 IP bytes per client packet.")
EXAMPLE_ACTIONS = [
    {"thought": "Detector and behaviour point to a scan; check what a reset reply means.",
     "action": "search_knowledge", "args": {"query": "SYN answered by RST closed port scan"}},
    {"thought": "Detector, behaviour and the passage agree.", "action": "final", "args": {}},
]
EXAMPLE_SEARCH = 'E3 returned NMAP-01: "You send a SYN packet ... a RST (reset) is indicative of a non-listener."'
EXAMPLE_ASSESSMENT = {
    "decision": "port_scan", "certainty": "high",
    "certainty_reason": "Margin 0.987, the SYN-then-RST behaviour matches the retrieved scan description, "
                        "and no tool failed.",
    "justification": {
        "observed_behaviour": [{"claim": "The client sent a SYN and the server answered with RST "
                                         "(history SrR, state REJ).", "evidence_ids": ["E2"]}],
        "model_evidence": {"explained_class": None, "output_scale": "probability",
                           "claims": [{"claim": "The detector scored port_scan 0.993, margin 0.987 over syn_flood.",
                                       "evidence_ids": ["E1"]}]},
        "security_interpretation": [{"claim": "In a SYN scan a RST reply marks a closed port, as in this flow.",
                                     "passage_ids": ["NMAP-01"], "evidence_ids": ["E3", "E2"]}],
        "uncertainty": [{"claim": "This is one flow; a scan normally spans many ports, which one flow cannot show.",
                         "evidence_ids": ["E2"]}]}}


def system_prompt(tool_names: tuple[str, ...], constrained: bool) -> str:
    tools = "\n".join(f"- {_TOOLS[n]}" for n in tool_names)
    example = "\n".join([
        "Example from a development case (your case will differ; never copy its numbers).",
        f"After {EXAMPLE_CONTEXT}",
        json.dumps(EXAMPLE_ACTIONS[0]), EXAMPLE_SEARCH, json.dumps(EXAMPLE_ACTIONS[1]),
        "Assessment:", json.dumps(EXAMPLE_ASSESSMENT)])
    parts = [
        "You are a network security analyst investigating one network flow (one connection) from a 5G O-RAN "
        "testbed. Decide whether it is benign traffic, a SYN flood, a TCP port scan or FTP brute force, using only "
        "evidence from the tools below. Investigate only the case you are given.",
        f"Tools (one call per turn):\n{tools}",
        "Each reply is exactly one JSON object and nothing else:\n"
        '{"thought": "<one or two sentences>", "action": "<tool name>", "args": {...}}\n'
        'When you have enough evidence reply {"thought": "...", "action": "final", "args": {}}; '
        "you will then be asked for the assessment.",
        "Every tool result comes back as an observation with an evidence ID (E1, E2, ...).",
        "Rules:\n"
        "1. Every claim cites the evidence IDs it rests on. Copy numbers exactly as the observations show them; "
        "never compute or invent numbers.\n"
        "2. Security claims cite passage IDs returned by search_knowledge, plus that search's evidence ID.\n"
        "3. Class scores are classifier outputs, not your certainty. Certainty is your own judgement: "
        "high = detector margin at least 0.5, the observed behaviour matches a retrieved description of the class, "
        "and no tool failed; medium = detector and behaviour agree but the margin is between 0.2 and 0.5, or one "
        "supporting piece is missing; low = any unresolved conflict or missing key evidence.\n"
        "4. If the detector reports LOW MARGIN (below 0.2), or the behaviour contradicts the retrieved description "
        "of the predicted class, make at least one follow-up call before deciding: explain_prediction for the "
        "runner-up class, or search_knowledge for the alternative. If the conflict remains, decide "
        "insufficient_evidence.\n"
        "5. If a tool fails, say so under uncertainty and cite the failed call's evidence ID.\n"
        "6. Decisions: benign, syn_flood, port_scan, ftp_bruteforce, insufficient_evidence.",
    ]
    if not constrained:
        parts.append(_ASSESSMENT_FORMAT)
    parts.append(example)
    return "\n\n".join(parts)


def task_message(case_id: str, prefetched: list[str]) -> str:
    text = f"Investigate case {case_id}."
    if prefetched:
        text += "\n\nEvidence gathered by the harness:\n\n" + "\n\n".join(prefetched)
    return text


ASSESSMENT_REQUEST = ("Write your final assessment now as one JSON object in the assessment format. Cite only "
                      "evidence IDs from the observations above.")
CLOSING_REQUEST = ("The investigation budget is exhausted. Write your final assessment now from the evidence so far, "
                   "as one JSON object in the assessment format. Name any missing evidence under uncertainty.")


def revision_request(errors: list[dict]) -> str:
    lines = []
    for e in errors:
        where = f" ({e['section']} claim {e['index']})" if e.get("section") is not None and e.get("index") is not None \
            else (f" ({e['section']})" if e.get("section") else "")
        lines.append(f"- {e['message']}{where}")
    return ("Your assessment failed validation:\n" + "\n".join(lines) +
            "\nReply with a corrected assessment as one JSON object.")


def rejection_message(reason: str) -> str:
    return f"Rejected: {reason}. Reply with one JSON action."
