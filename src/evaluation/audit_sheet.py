"""The justification audit (Part 4.1): put, for each investigation, the true class beside the agent's decision and
every claim beside the saved result it cites, and apply my audit rules to each claim and case.

    python -m evaluation.audit_sheet RUN_DIR... [--out results/evaluation/audit-sheet.md]

Read after the runs, like evaluation.score: the true classes come from the selection file (evaluator only).
Writes the sheet and audit.json ([{"investigation_id", "claims_checked", "unsupported"}], read by evaluation.score).

A claim is unsupported if any rule fails (my rules; they check numbers, values and sources, not whether an
interpretation in words is right):
  R1  a number, or a field or value name, in the claim is not in the results it cites;
  R2  a model_prediction or model_explanation entry differs from run_detector or explain_prediction (class, score,
      value, SHAP within 0.0001, direction matching the SHAP sign);
  R3  it cites an event that does not exist or a tool call that failed;
  R4  a scientific justification cites no passage, a passage retrieve_knowledge did not return, or only passages
      about another topic than the decision (topics below; TCP, IP and Zeek connection states fit every decision).
"""
import argparse
import json
import re
from pathlib import Path

from evaluation.score import predicted_class

NUMBER = re.compile(r"(?<![\w.-])-?\d+(?:\.\d+)?%?")
FIELD = re.compile(r"\b[a-z]+(?:_[a-z0-9]+)+\b")
GENERAL = {"RFC9293", "RFC791", "ZEEK"}
TOPICS = {"benign": {"RFC959"},
          "syn_flood": {"RFC4987", "MITRE-T1499.001", "MITRE-T1498.001", "MITRE-T1499.002"},
          "port_scan": {"NMAP", "MITRE-T1046", "MITRE-T1595.001"},
          "ftp_bruteforce": {"RFC959", "MITRE-T1110.001", "MITRE-T1110.003"}}
SURE = 0.9  # a detector top score below this is a case where alternatives or uncertainty should be stated


def _strings(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in _strings(v)]
    return []


def _numbers(obj) -> list[float]:
    if isinstance(obj, bool):
        return []
    if isinstance(obj, (int, float)):
        return [float(obj)]
    if isinstance(obj, dict):
        return [n for v in obj.values() for n in _numbers(v)]
    if isinstance(obj, list):
        return [n for v in obj for n in _numbers(v)]
    return []


def _number_found(token: str, numbers: list[float]) -> bool:
    percent = token.endswith("%")
    x = float(token.rstrip("%"))
    decimals = len(token.rstrip("%").split(".")[1]) if "." in token else 0
    for r in numbers:
        for candidate in ((r * 100,) if percent else (r, r * 100)):
            if round(candidate, decimals) == round(x, decimals) or abs(candidate - x) < 1e-9:
                return True
    return False


def check_claim(text: str, cited: list[dict]) -> tuple[list[str], list[str]]:
    """The claim's numbers, field names and values, split into found in the cited results and not found there."""
    blob = json.dumps([e.get("result") for e in cited]).lower()
    numbers = [n for e in cited for n in _numbers(e.get("result"))]
    found = [s for s in dict.fromkeys(s for e in cited for s in _strings(e.get("result")))
             if 2 <= len(s) <= 40 and re.search(rf"(?<![\w-]){re.escape(s)}(?![\w-])", text)]
    missing = []
    for token in dict.fromkeys(NUMBER.findall(text)):
        if not re.fullmatch(r"\d{4}", token) and token not in found:
            (found if _number_found(token, numbers) else missing).append(token)
    for token in dict.fromkeys(FIELD.findall(text)):
        if token not in found:
            (found if token in blob else missing).append(token)
    return found, missing


def _same(a, b) -> bool:
    if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool):
        return abs(a - b) <= 1e-4 * max(1.0, abs(b))
    return a == b


def _topic(passage_id: str) -> str:
    return passage_id.rsplit("-", 1)[0]


def sheet(folder: Path, truth: dict) -> tuple[dict, str]:
    response = json.loads((folder / "response.json").read_text())
    validation = json.loads((folder / "validation.json").read_text())
    inv = json.loads((folder / "investigation.json").read_text())
    events = [e for e in json.loads((folder / "trace.json").read_text()) if e.get("type") == "event"]
    by_id = {e["event_id"]: e for e in events}
    a = response.get("assessment") or {}
    slot = truth.get(response.get("case_id"), {})
    stated = predicted_class(response, require_complete=False)
    detector = next((e["result"][0] for e in events if e["name"] == "run_detector" and e["status"] == "ok"
                     and e.get("result")), None)
    det_class = max((k for k in detector if k != "flow_id"), key=detector.get) if detector else None
    det_score = detector.get(det_class) if detector else None
    passages = {p["passage_id"]: p for e in events if e["name"] == "retrieve_knowledge" and e["status"] == "ok"
                for p in (e.get("result") or [])}
    on_topic = GENERAL | TOPICS.get(stated, set().union(*TOPICS.values()))
    searches = [(e["event_id"], (e.get("arguments") or {}).get("keywords"), [p["passage_id"] for p in e.get("result")
                 or []]) for e in events if e["name"] == "retrieve_knowledge"]
    tools = [f"{e['name']}{'' if e['status'] == 'ok' else ' (' + e['status'] + ')'}" for e in events
             if e["kind"] == "tool"]
    row = {"investigation_id": response["investigation_id"], "case_id": response.get("case_id"),
           "kind": slot.get("kind"), "true_class": slot.get("true_class"), "detector": det_class,
           "detector_score": det_score, "stated": stated, "correct": stated == slot.get("true_class"),
           "status": response.get("status"), "seconds": inv["resources"].get("seconds"), "claims": 0,
           "unsupported": 0, "rules": {}}
    failed: dict[str, list[int]] = {"numbers": [], "explanation": [], "justification": []}
    justifications = 0
    table = ["| # | Section | Claim | Cites | Found in cited result | Not found | Supported? (rules) |",
             "|---|---|---|---|---|---|---|"]

    def add(section: str, text: str, ids: list[str], extra: str = "", r2: bool = False,
            r4: str | None = None) -> None:
        row["claims"] += 1
        n = row["claims"]
        cited = [by_id[i] for i in ids if i in by_id]
        found, missing = check_claim(text, cited)
        reasons = []
        if missing:
            reasons.append("R1 " + ", ".join(missing))
        if r2:
            reasons.append("R2")
        bad = [i for i in ids if i not in by_id or by_id[i]["status"] != "ok"]
        if bad:
            reasons.append("R3 " + ", ".join(bad))
        if r4:
            reasons.append("R4 " + r4)
        for r in reasons:
            row["rules"][r[:2]] = row["rules"].get(r[:2], 0) + 1
        if reasons:
            row["unsupported"] += 1
            if section == "justification":
                failed["justification"].append(n)
            elif section == "explanation":
                failed["explanation"].append(n)
            if any(r[:2] in ("R1", "R2", "R3") for r in reasons):
                failed["numbers"].append(n)
        table.append(f"| {n} | {section} | {text.replace('|', '/')}{extra} | {', '.join(ids)} | {', '.join(found)} | "
                     f"{', '.join(missing)} | {'no: ' + '; '.join(reasons) if reasons else 'yes'} |")

    mp = a.get("model_prediction") or {}
    if mp:
        ok = detector is not None and mp.get("predicted_class") == det_class and _same(mp.get("score"), det_score)
        add("model_prediction", f"{mp.get('predicted_class')} {mp.get('score')}", mp.get("evidence_ids") or [],
            "" if ok else " **(differs from run_detector)**", r2=not ok)
    for c in a.get("observed_behaviour") or []:
        add("observed", c.get("claim", ""), c.get("evidence_ids") or [])
    shap = {f["feature"]: f for e in events if e["name"] == "explain_prediction" and e["status"] == "ok"
            for r in (e.get("result") or []) for f in r.get("all_features", r.get("features", []))}
    for c in a.get("model_explanation") or []:
        f = shap.get(c.get("feature"))
        sign = None if not f else ("towards" if f["shap"] > 0 else "away" if f["shap"] < 0 else "neutral")
        match = (f is not None and _same(c.get("value"), f["value"]) and _same(c.get("shap"), f["shap"])
                 and sign == c.get("direction"))
        add("explanation", f"{c.get('feature')}={c.get('value')} shap {c.get('shap')} {c.get('direction')}: "
            f"{c.get('claim', '')}", c.get("evidence_ids") or [],
            "" if match else f" **(explain_prediction has {f and (f['value'], f['shap'], sign)})**", r2=not match)
    for c in a.get("scientific_justification") or []:
        justifications += 1
        cites, fits, r4 = [], False, None
        for s in c.get("source_citations") or []:
            pid = s.get("passage_id") or ""
            hit = passages.get(pid)
            fits = fits or (hit is not None and _topic(pid) in on_topic)
            cites.append(f"{pid}: " + (f"\"{hit['title']}: {hit.get('text', '')[:160]}...\"" if hit
                                       else "**not returned by retrieve_knowledge**"))
        if not cites:
            r4 = "no passage"
        elif not any(passages.get(s.get("passage_id")) for s in c["source_citations"]):
            r4 = "passage not returned"
        elif not fits:
            r4 = f"passages not about {stated}"
        add("justification", c.get("claim", ""), c.get("evidence_ids") or [],
            (" <br>Passages: " + " <br>".join(cites)) if cites else " <br>**No passage cited.**", r4=r4)
    alternatives = a.get("alternative_explanations") or []
    conflicting = a.get("conflicting_evidence") or []
    for c in alternatives:
        add("alternative", c.get("claim", json.dumps(c)) if isinstance(c, dict) else str(c),
            (c.get("evidence_ids") or []) if isinstance(c, dict) else [])
    for c in conflicting:
        add("conflicting", c.get("claim", json.dumps(c)) if isinstance(c, dict) else str(c),
            (c.get("evidence_ids") or []) if isinstance(c, dict) else [])

    uncertainty = str(a.get("uncertainty") or "")
    if alternatives or conflicting:
        alt = f"yes: {len(alternatives)} alternatives, {len(conflicting)} conflicting; uncertainty {uncertainty!r}"
    elif det_score is not None and det_score >= SURE:
        alt = f"acceptable: the detector was sure ({det_score}); no alternatives; uncertainty {uncertainty!r}"
    elif re.search(r"medium|high", uncertainty, re.I):
        alt = f"partly: the detector was unsure ({det_score}) and uncertainty is {uncertainty!r}, but no alternatives"
    else:
        alt = f"no: the detector was unsure ({det_score}), yet uncertainty is {uncertainty!r} and no alternatives"
    row["checks"] = {
        "numbers": "yes" if not failed["numbers"] else f"no: claims {failed['numbers']}",
        "explanation": ("not given" if not a.get("model_explanation") else
                        "yes" if not failed["explanation"] else f"no: claims {failed['explanation']}"),
        "passages": ("no justification" if not justifications else
                     "yes" if not failed["justification"] else
                     f"{justifications - len(failed['justification'])} of {justifications} supported"),
        "alternatives": alt}
    out = [f"## {response['investigation_id'][-3:]} {response.get('case_id')}: true {slot.get('true_class')} "
           f"({slot.get('kind')}), detector {det_class} {det_score}, agent said {stated} "
           f"({'right' if row['correct'] else 'wrong'}); {row['unsupported']} of {row['claims']} claims unsupported",
           "",
           f"- Status {response.get('status')}, {row['seconds']} s, {inv['resources'].get('model_calls')} model "
           f"calls. Tools in order: {', '.join(tools)}.",
           "- Knowledge searches: " + ("; ".join(f"{i} {k} -> {p or 'nothing'}" for i, k, p in searches) or "none"),
           "- Validator: " + ("; ".join(validation.get("structural_validation", {}).get("errors", [])
                                        + [f"{u['passage_id']} at {u['at']}: {u['reason']}" for u in validation.get(
                                            "source_validation", {}).get("unresolved_citations", [])]) or "passed"),
           "", *table, "", f"Recommended response: {a.get('recommended_response')}", "",
           "| Case check (Part 4.1) | Result of the rules |", "|---|---|",
           f"| Numbers right? | {row['checks']['numbers']} |",
           f"| Agrees with the explanation? | {row['checks']['explanation']} |",
           f"| Passages support the claims? | {row['checks']['passages']} |",
           f"| Alternatives and uncertainty handled? | {row['checks']['alternatives']} |", ""]
    return row, "\n".join(out)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("runs", nargs="+", type=Path)
    p.add_argument("--cases", type=Path, default=Path("artifacts/evaluator/evaluation_cases.json"))
    p.add_argument("--out", type=Path, default=Path("results/evaluation/audit-sheet.md"))
    a = p.parse_args()
    truth = {s["case_id"]: s for s in json.loads(a.cases.read_text())["slots"]}
    folders = [f for f in a.runs if (f / "response.json").is_file()]
    rows, parts = zip(*(sheet(f, truth) for f in folders))
    claims, unsupported = sum(r["claims"] for r in rows), sum(r["unsupported"] for r in rows)
    rules: dict[str, int] = {}
    for r in rows:
        for k, v in r["rules"].items():
            rules[k] = rules.get(k, 0) + v
    head = ["# Justification audit", "",
            "I defined the rules below; this sheet applies them to every claim of every investigation, and I "
            "reviewed and approved the result. The rules check numbers, values and sources, not whether an "
            "interpretation in words is right.", "",
            "**A claim is unsupported** if any rule fails. R1: a number, or a field or value name, in the claim is "
            "not in the results it cites. R2: a model_prediction or model_explanation entry differs from run_detector "
            "or explain_prediction (class, score, value, SHAP within 0.0001, direction matching the sign). R3: it cites "
            "an event that does not exist or a tool call that failed. R4: a scientific justification cites no "
            "passage, a passage retrieve_knowledge did not return, or only passages about another topic than the "
            "decision (syn_flood: RFC 4987, MITRE T1498/T1499; port_scan: Nmap, MITRE T1046/T1595; ftp_bruteforce: "
            "RFC 959, MITRE T1110; benign: RFC 959; TCP, IP and Zeek fit every decision).", "",
            "**Case checks.** Alternatives and uncertainty are handled if the answer gives alternatives or "
            f"conflicting evidence, or the detector was sure (top score >= {SURE}), or, when it was not, the "
            "uncertainty is medium or high.", "",
            "**Case kinds.** typical: a random case of its class; attack_like: benign traffic that looks like an "
            "attack; hard: the detector got it wrong, or was least sure; hard_pool: the port-6969 FTP case whose "
            "label disagrees with its behaviour.", "",
            f"**Total:** {unsupported} of {claims} claims unsupported ({unsupported / claims:.0%}); failures by rule: "
            + ", ".join(f"{k} {v}" for k, v in sorted(rules.items())) + ".", "",
            "| Inv | Case | Kind | True | Detector | Agent said | Right? | Status | s | Unsupported |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    head += [f"| {r['investigation_id'][-3:]} | {r['case_id']} | {r['kind']} | {r['true_class']} | {r['detector']} "
             f"{r['detector_score']} | {r['stated']} | {'yes' if r['correct'] else 'no'} | {r['status']} | "
             f"{r['seconds']} | {r['unsupported']} of {r['claims']} |" for r in rows]
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(head) + "\n\n" + "\n".join(parts))
    audit = a.out.with_name("audit.json")
    audit.write_text(json.dumps([{"investigation_id": r["investigation_id"], "claims_checked": r["claims"],
                                  "unsupported": r["unsupported"], "rules": r["rules"], "checks": r["checks"]}
                                 for r in rows], indent=1) + "\n")
    print(f"{a.out}, {audit}: {unsupported} of {claims} claims unsupported; by rule {rules}")


if __name__ == "__main__":
    main()
