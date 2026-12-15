"""Plain-language facts about a flow for query_flows: Zeek history letters, connection states, benign
percentile bands.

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
