"""Constants fixed by the detector design (docs/detector-design.md)."""

CLASSES: tuple[str, ...] = ("benign", "syn_flood", "port_scan", "ftp_bruteforce")
EDGE_SERVER = "192.168.0.10"  # attack target; used to select rows only, never as a feature
SEED = 42
TRAIN_CUTOFF = 0.70  # cumulative share of each class's connections
VAL_CUTOFF = 0.85

# Spec 7.1: which network_data rows make up each class.
SELECTION: dict[str, str] = {
    "benign": "attack_type = 'benign'",
    "syn_flood": f"attack_type = 'syn' AND proto = 'tcp' AND dst_ip = '{EDGE_SERVER}'",
    "port_scan": f"attack_type = 'portscan_tcp' AND proto = 'tcp' AND dst_ip = '{EDGE_SERVER}'",
    "ftp_bruteforce": f"attack_type = 'ftp' AND proto = 'tcp' AND dst_ip = '{EDGE_SERVER}' AND dst_port = 21",
}
# Refused connections to port 6969 in the FTP session: kept out of training, used as agent hard cases.
HARD_CASE_POOL = "hard_case_ftp_6969"
HARD_CASE_SELECTION = f"attack_type = 'ftp' AND proto = 'tcp' AND dst_ip = '{EDGE_SERVER}' AND dst_port = 6969"

# Zeek conn.log fields; identical for every row of one uid (the cross join only repeats them).
CONNECTION_COLUMNS: list[str] = [
    "src_ip", "src_port", "dst_ip", "dst_port", "proto", "service", "duration", "src_bytes",
    "dst_bytes", "conn_state", "missed_bytes", "history", "src_pkts", "src_ip_bytes", "dst_pkts",
    "dst_ip_bytes",
]

LABEL_COLUMNS = frozenset({"traffic_type", "attack_category", "attack_type"})
MODEL_FORBIDDEN: frozenset[str] = frozenset(
    {"uid", "src_ip", "dst_ip", "src_port", "dst_port", "ip_proto"}) | LABEL_COLUMNS
CASE_FORBIDDEN: frozenset[str] = frozenset(
    {"uid", "src_ip", "dst_ip", "src_port", "cls", "pool"}) | LABEL_COLUMNS

# What the agent may see about a case (raw dst_port included, as observed behaviour).
AGENT_FIELDS: tuple[str, ...] = (
    "proto", "service", "duration", "src_bytes", "dst_bytes", "missed_bytes", "src_pkts", "dst_pkts",
    "src_ip_bytes", "dst_ip_bytes", "conn_state", "history", "dst_port", "http_requests", "any_get",
    "any_http_error", "any_file", "file_bytes_max",
)

# Zeek history letters: uppercase = sent by the connecting side, lowercase = by the responder.
HISTORY_LETTERS: dict[str, str] = {
    "s": "syn", "h": "synack", "a": "ack", "d": "data", "f": "fin", "r": "rst", "c": "badchecksum",
    "g": "gap", "t": "retrans", "w": "zerowin", "i": "inconsistent", "q": "multiflag",
}

PORT_RANGES: dict[str, tuple[int, int]] = {
    "well_known": (0, 1023), "registered": (1024, 49151), "dynamic": (49152, 65535),
}

RF_GRID: dict[str, list] = {"n_estimators": [100, 300], "max_depth": [None, 20], "min_samples_leaf": [1, 5]}
DT_MAX_DEPTHS: list = [5, 10, 20, None]

REFERENCE_PERCENTILES: tuple[int, ...] = (1, 5, 25, 50, 75, 95, 99)
REFERENCE_NUMERIC: tuple[str, ...] = (
    "duration", "src_bytes", "dst_bytes", "missed_bytes", "src_pkts", "dst_pkts", "src_ip_bytes",
    "dst_ip_bytes", "src_bytes_per_pkt", "dst_bytes_per_pkt", "http_requests", "file_bytes_max",
)
