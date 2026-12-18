"""inspect_traffic: the flows a query_flows result saved, with what their values mean and how they compare with
benign training traffic. Nothing is saved: the model can call it again whenever it needs the values.

Per flow: every column of the flows table, conn_state_meaning and history_meaning in plain words, and
benign_comparison against models/detector/benign_reference.json (fitted on benign training connections only):
- numeric_band: the percentile band of benign traffic each number falls in (e.g. p1_p5),
- value_share: the share of benign flows with the same value of each categorical column,
- unusual: plain sentences for values outside the typical benign range (p5-p95) or seen in under 1% of benign flows.
"""
from system.describe import BAND_TEXT, CONN_STATES, decode_history, percentile_band
from system.flowdb import COLUMNS

TOOL_NAME = "inspect_traffic"
TYPICAL_BANDS = ("p5_p25", "p25_p75", "p75_p95")
RARE_SHARE = 0.01  # a value seen in under 1% of benign training flows counts as unusual
CATEGORICAL = ("proto", "service", "conn_state", "dst_port_range", "history")
# benign_reference.json names -> flow columns (the detector's *_bytes_per_pkt are IP bytes per packet)
NUMERIC = {"duration": "duration", "src_bytes": "src_bytes", "dst_bytes": "dst_bytes", "missed_bytes": "missed_bytes",
           "src_pkts": "src_pkts", "dst_pkts": "dst_pkts", "src_ip_bytes": "src_ip_bytes",
           "dst_ip_bytes": "dst_ip_bytes", "src_bytes_per_pkt": "src_ip_bytes_per_pkt",
           "dst_bytes_per_pkt": "dst_ip_bytes_per_pkt", "http_requests": "http_requests",
           "file_bytes_max": "file_bytes_max"}


class TrafficInspector:
    def __init__(self, reference: dict) -> None:
        self.reference = reference

    def inspect(self, flows: list[dict]) -> list[dict]:
        return [self.record(f) for f in flows]

    def record(self, row: dict) -> dict:
        """One flow as the model sees it: its columns, plain meanings and the benign comparison."""
        ref = self.reference
        bands = {col: percentile_band(float(row[col]), ref["numeric"][name]) for name, col in NUMERIC.items()}
        shares = {col: round(float(ref["categorical"][col].get(str(row[col]), 0.0)), 4) for col in CATEGORICAL}
        unusual = [f"{col}={float(row[col]):g} is {BAND_TEXT[b]}" for col, b in bands.items() if b not in TYPICAL_BANDS]
        unusual += [f"{col}={row[col]} is seen in {s:.2%} of benign flows" for col, s in shares.items()
                    if s < RARE_SHARE]
        steps = decode_history(str(row["history"]))
        return {**{c: row[c] for c in COLUMNS},
                "conn_state_meaning": CONN_STATES.get(str(row["conn_state"]), "Unknown connection state."),
                "history_meaning": "; ".join(f"{s['letter']}={s['side'] or '?'} {s['event']}" for s in steps)
                                   or "no packets recorded",
                "benign_comparison": {"numeric_band": bands, "value_share": shares, "unusual": unusual}}
