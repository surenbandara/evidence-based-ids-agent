"""How tool results are shown to the model: the full JSON, or a few compact lines (spec 6.2 and 8).

The trace always keeps the full result; the configuration only chooses what the model reads.
"""
import json

import numpy as np


def fmt(x) -> str:
    """Integers stay whole; other numbers get 3 significant digits, never in exponent form."""
    if isinstance(x, (int, np.integer)) and not isinstance(x, bool):
        return str(int(x))
    x = float(x)
    if x == int(x) and abs(x) < 1e15:
        return str(int(x))
    return np.format_float_positional(x, precision=3, unique=False, fractional=False, trim="-")


def _pct(share: float) -> str:
    return f"{fmt(share * 100)}%"


def _signed(v: float) -> str:
    return ("+" if v >= 0 else "") + fmt(v)


def _detector(r: dict) -> list[str]:
    scores = ", ".join(f"{c} {fmt(s)}" for c, s in r["class_scores"].items())
    lines = [f"Detector prediction: {r['predicted_class']} (runner-up {r['runner_up']}, margin {fmt(r['margin'])})",
             f"Class scores: {scores}"]
    if r["low_margin"]:
        lines.append("LOW MARGIN: the two highest class scores are close.")
    return lines + [f"Note: {r['note']}"]


def _inspect(r: dict) -> list[str]:
    o, d = r["observed"], r["derived"]
    cat = r["benign_comparison"]["categorical"]
    history = "; ".join(f"{s['side'] or 'zeek'} {s['event']}" for s in r["history_steps"]) or "no history recorded"
    lines = [
        f"Flow: {o['proto']}, service {o['service']}, destination port {o['dst_port']} ({d['dst_port_range']}), "
        f"duration {fmt(o['duration'])} s",
        f"Client to server: {fmt(o['src_pkts'])} packets, {fmt(o['src_ip_bytes'])} IP bytes "
        f"({fmt(d['src_ip_bytes_per_pkt'])} per packet), {fmt(o['src_bytes'])} payload bytes",
        f"Server to client: {fmt(o['dst_pkts'])} packets, {fmt(o['dst_ip_bytes'])} IP bytes "
        f"({fmt(d['dst_ip_bytes_per_pkt'])} per packet), {fmt(o['dst_bytes'])} payload bytes",
        f"Connection state {o['conn_state']}: {r['conn_state_meaning']} "
        f"Benign training connections with this state: {_pct(cat['conn_state']['benign_share'])}",
        f"History {o['history']}: {history}. "
        f"Benign training connections with this history: {_pct(cat['history']['benign_share'])}",
    ]
    if o["http_requests"] or o["any_file"]:
        lines.append(f"HTTP: {fmt(o['http_requests'])} requests, GET {o['any_get']}, error status {o['any_http_error']}, "
                     f"file transferred {o['any_file']} (largest {fmt(o['file_bytes_max'])} bytes)")
    unusual = [f"- {name} {fmt(item['value'])}: {item['text']}"
               for name, item in r["benign_comparison"]["numeric"].items() if item["band"] != "p25_p75"]
    if unusual:
        lines += ["Outside the middle half of benign training traffic:"] + unusual
    return lines + [r["reference_note"]]


def _explain(r: dict) -> list[str]:
    lines = [f"SHAP explanation for class {r['explained_class']} ({r['output_scale']} scale): "
             f"base value {fmt(r['base_value'])}, score {fmt(r['score'])}", "Top contributions:"]
    lines += [f"- {f['description']} = {fmt(f['value'])} (SHAP {_signed(f['shap'])})" for f in r["top_features"]]
    return lines + [f"All other features together: {_signed(r['rest_sum'])}", f"Note: {r['note']}"]


def _search(r: dict) -> list[str]:
    if not r["results"]:
        return [f"Query: {r['query']!r}. No passages matched the query."]
    lines = [f"Query: {r['query']!r}. {len(r['results'])} passages:"]
    for p in r["results"]:
        lines += [f"[{p['passage_id']}] {p['source']['title']} ({p['source']['url']})", p["text"]]
    return lines


_COMPACT = {"run_detector": _detector, "inspect_traffic": _inspect, "explain_prediction": _explain,
            "search_knowledge": _search}


def render_observation(evidence_id: str, tool: str, status: str, result: dict | None, error: str | None,
                       fmt_name: str) -> str:
    head = f"Observation {evidence_id} ({tool}, {status}):"
    if status != "ok":
        return f"{head}\ntool failed: {error}"
    if fmt_name == "full":
        return f"{head}\n{json.dumps(result, sort_keys=True)}"
    return "\n".join([head] + _COMPACT[tool](result))


def summarise(tool: str, result: dict) -> str:
    """One line for evidence tables in reports and audit sheets."""
    if tool == "run_detector":
        line = (f"predicted {result['predicted_class']}, score {fmt(result['class_scores'][result['predicted_class']])}, "
                f"margin {fmt(result['margin'])}")
        return line + (", LOW MARGIN" if result["low_margin"] else "")
    if tool == "inspect_traffic":
        o, d = result["observed"], result["derived"]
        return (f"{o['proto']} port {o['dst_port']}, {o['conn_state']}, history {o['history']}, "
                f"{fmt(o['src_pkts'])} client packets of {fmt(d['src_ip_bytes_per_pkt'])} IP bytes")
    if tool == "explain_prediction":
        top = result["top_features"][0] if result["top_features"] else None
        lead = f", top feature {top['feature']} (SHAP {_signed(top['shap'])})" if top else ""
        return f"SHAP for {result['explained_class']}{lead}"
    if tool == "search_knowledge":
        ids = [p["passage_id"] for p in result["results"]]
        return f"{len(ids)} passages: {', '.join(ids)}" if ids else "no passages"
    return tool
