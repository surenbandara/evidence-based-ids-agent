"""Plain-language facts about a flow: Zeek history letters, connection states, benign percentile bands.

Connection-state wording follows the Zeek documentation for conn.log `conn_state`
(https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html); "originator" is the connecting side.
"""
from detector.config import HISTORY_LETTERS

CONN_STATES: dict[str, str] = {
    "S0": "Connection attempt seen, no reply.",
    "S1": "Connection established, not terminated.",
    "SF": "Normal establishment and termination.",
    "REJ": "Connection attempt rejected.",
    "S2": "Connection established and close attempt by originator seen (but no reply from responder).",
    "S3": "Connection established and close attempt by responder seen (but no reply from originator).",
    "RSTO": "Connection established, originator aborted (sent a RST).",
    "RSTR": "Responder sent a RST.",
    "RSTOS0": "Originator sent a SYN followed by a RST, we never saw a SYN-ACK from the responder.",
    "RSTRH": "Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator.",
    "SH": "Originator sent a SYN followed by a FIN, we never saw a SYN ACK from the responder "
          "(hence the connection was \"half\" open).",
    "SHR": "Responder sent a SYN ACK followed by a FIN, we never saw a SYN from the originator.",
    "OTH": "No SYN seen, just midstream traffic (one example of this is a \"partial connection\" that was not "
           "later closed).",
}

_EVENT_WORDS = {
    "syn": "SYN", "synack": "SYN-ACK", "ack": "pure ACK", "data": "payload data", "fin": "FIN", "rst": "RST",
    "badchecksum": "packet with a bad checksum", "gap": "content gap", "retrans": "retransmitted payload",
    "zerowin": "zero window", "inconsistent": "inconsistent packet", "multiflag": "multi-flag packet",
}
HISTORY_EVENTS: dict[str, str] = {letter: _EVENT_WORDS[word] for letter, word in HISTORY_LETTERS.items()}
FLIP_EVENT = "Zeek flipped the connection direction (the responder looked like the originator)"

BANDS: tuple[str, ...] = ("below_p1", "p1_p5", "p5_p25", "p25_p75", "p75_p95", "p95_p99", "above_p99")
BAND_TEXT: dict[str, str] = {
    "below_p1": "below the 1st percentile of benign training connections",
    "p1_p5": "between the 1st and 5th percentiles of benign training connections",
    "p5_p25": "between the 5th and 25th percentiles of benign training connections",
    "p25_p75": "within the middle half (25th to 75th percentiles) of benign training connections",
    "p75_p95": "between the 75th and 95th percentiles of benign training connections",
    "p95_p99": "between the 95th and 99th percentiles of benign training connections",
    "above_p99": "above the 99th percentile of benign training connections",
}
# Middle band first, so a value tied across several bands (e.g. all percentiles 0) reads as typical.
_BAND_ORDER = (("p25_p75", "p25", "p75"), ("p5_p25", "p5", "p25"), ("p75_p95", "p75", "p95"),
               ("p1_p5", "p1", "p5"), ("p95_p99", "p95", "p99"))


def decode_history(history: str) -> list[dict]:
    """Zeek history letters in order: uppercase = sent by the client (connecting side), lowercase = by the server."""
    steps = []
    for ch in "" if history == "-" else history:
        if ch == "^":
            steps.append({"letter": ch, "side": None, "event": FLIP_EVENT})
        elif ch.lower() in HISTORY_EVENTS:
            steps.append({"letter": ch, "side": "client" if ch.isupper() else "server",
                          "event": HISTORY_EVENTS[ch.lower()]})
        else:
            steps.append({"letter": ch, "side": None, "event": "unknown history letter"})
    return steps


def percentile_band(value: float, pcts: dict[str, float]) -> str:
    if value < pcts["p1"]:
        return "below_p1"
    if value > pcts["p99"]:
        return "above_p99"
    for band, lo, hi in _BAND_ORDER:
        if pcts[lo] <= value <= pcts[hi]:
            return band
    return "p25_p75"  # unreachable for monotone percentiles


def ip_bytes_per_pkt(ip_bytes: float, pkts: float) -> float:
    """IP bytes per packet, headers included (as the detector computes it); 0.0 when no packets were sent."""
    return float(ip_bytes) / float(pkts) if pkts > 0 else 0.0


_NUMERIC_FEATURES = {
    "duration": "connection duration in seconds",
    "src_bytes": "payload bytes sent by the connecting side (client)",
    "dst_bytes": "payload bytes sent by the responder (server)",
    "missed_bytes": "bytes the capture missed (content gaps)",
    "src_pkts": "packets sent by the connecting side",
    "dst_pkts": "packets sent by the responder",
    "src_ip_bytes": "IP bytes sent by the connecting side (headers included)",
    "dst_ip_bytes": "IP bytes sent by the responder (headers included)",
    "src_bytes_per_pkt": "IP bytes per packet sent by the connecting side (headers included)",
    "dst_bytes_per_pkt": "IP bytes per packet sent by the responder (headers included)",
    "http_requests": "number of HTTP requests in the connection",
    "any_get": "1 if any HTTP request used GET",
    "any_http_error": "1 if any HTTP response had an error status",
    "any_file": "1 if a file was transferred",
    "file_bytes_max": "size in bytes of the largest transferred file",
    "server_data_first": "1 if the responder sent payload before the connecting side did (as in a server greeting)",
}
_ONE_HOT_FIELDS = {"dst_port_range": "destination port range", "proto": "transport protocol", "service": "service",
                   "conn_state": "connection state"}
_LETTER_OF = {word: letter for letter, word in HISTORY_LETTERS.items()}


def describe_feature(name: str) -> str:
    """A plain-language description of one detector feature, for SHAP explanations."""
    if name in _NUMERIC_FEATURES:
        return _NUMERIC_FEATURES[name]
    if "=" in name:
        field, value = name.split("=", 1)
        label = _ONE_HOT_FIELDS.get(field, field)
        if value == "other":
            return f"1 if the {label} is a value not seen in training"
        if field == "service" and value == "none":
            return "1 if Zeek identified no service"
        meaning = f" ({CONN_STATES[value].rstrip('.')})" if field == "conn_state" and value in CONN_STATES else ""
        return f"1 if the {label} is {value}{meaning}"
    if name == "hist_flipped":
        return "number of times Zeek flipped the connection direction (history ^)"
    if name.startswith(("hist_orig_", "hist_resp_")):
        side, word = name[5:9], name[10:]
        letter = _LETTER_OF[word]
        who = "the connecting side" if side == "orig" else "the responder"
        shown = letter.upper() if side == "orig" else letter
        return f"number of times history letter {shown} ({HISTORY_EVENTS[letter]} from {who}) appears"
    return f"detector feature {name}"
