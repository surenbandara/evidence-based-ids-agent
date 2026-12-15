"""Turn one-row-per-connection frames into the model's numeric inputs (spec 7.3)."""
import numpy as np
import pandas as pd

from detector.config import HISTORY_LETTERS, PORT_RANGES

NUMERIC = ["duration", "src_bytes", "dst_bytes", "missed_bytes", "src_pkts", "dst_pkts", "src_ip_bytes",
           "dst_ip_bytes"]
HTTP_SUMMARY = ["http_requests", "any_get", "any_http_error", "any_file", "file_bytes_max"]
PORT_RANGE_VALUES = ["well_known", "registered", "dynamic", "not_applicable"]
CATEGORICAL = ["proto", "service", "conn_state"]
HISTORY_KEYS = [f"hist_{side}_{word}" for word in HISTORY_LETTERS.values() for side in ("orig", "resp")] + ["hist_flipped"]
PREPROCESSING_VERSION = "1"


def port_range(port: int, proto: str) -> str:
    """Coarse destination-port band; ports carry no meaning outside TCP and UDP."""
    if proto not in ("tcp", "udp"):
        return "not_applicable"
    for name, (low, high) in PORT_RANGES.items():
        if low <= port <= high:
            return name
    return "not_applicable"


def history_counts(history: str) -> dict[str, int]:
    """Count each Zeek history letter per side; '-' and unknown characters count as nothing."""
    counts = dict.fromkeys(HISTORY_KEYS, 0)
    for ch in history:
        if ch == "^":
            counts["hist_flipped"] += 1
        elif ch.lower() in HISTORY_LETTERS:
            side = "orig" if ch.isupper() else "resp"
            counts[f"hist_{side}_{HISTORY_LETTERS[ch.lower()]}"] += 1
    return counts


def server_data_first(history: str) -> int:
    """1 if the responder sent payload (d) before the connecting side did (D), as in an FTP greeting."""
    d = history.find("d")
    big_d = history.find("D")
    return int(d >= 0 and (big_d < 0 or d < big_d))


def _normalise(conn: pd.DataFrame, column: str) -> pd.Series:
    values = conn[column].astype(str)
    return values.replace("-", "none") if column == "service" else values


class FeatureEncoder:
    """One-hot vocabularies are learned in fit() from training rows only; everything else is fixed."""

    def __init__(self) -> None:
        self.vocabularies: dict[str, list[str]] = {}
        self.feature_names: list[str] = []

    def fit(self, conn: pd.DataFrame) -> "FeatureEncoder":
        self.vocabularies = {c: sorted(_normalise(conn, c).unique()) for c in CATEGORICAL}
        self.feature_names = (
            NUMERIC + ["src_bytes_per_pkt", "dst_bytes_per_pkt"] + HTTP_SUMMARY + ["server_data_first"]
            + [f"dst_port_range={v}" for v in PORT_RANGE_VALUES]
            + [f"{c}={v}" for c in CATEGORICAL for v in self.vocabularies[c] + ["other"]]
            + HISTORY_KEYS
        )
        return self

    def transform(self, conn: pd.DataFrame) -> pd.DataFrame:
        if not self.feature_names:
            raise RuntimeError("FeatureEncoder.transform called before fit")
        out: dict[str, np.ndarray] = {c: conn[c].to_numpy(dtype=float) for c in NUMERIC}
        for side in ("src", "dst"):
            num = conn[f"{side}_ip_bytes"].to_numpy(dtype=float)
            pkts = conn[f"{side}_pkts"].to_numpy(dtype=float)
            out[f"{side}_bytes_per_pkt"] = np.divide(num, pkts, out=np.zeros_like(num), where=pkts > 0)
        for c in HTTP_SUMMARY:
            out[c] = conn[c].to_numpy(dtype=float)

        histories = conn["history"].astype(str)
        unique = histories.unique()
        out["server_data_first"] = histories.map({h: server_data_first(h) for h in unique}).to_numpy(dtype=float)

        ranges = [port_range(int(p), str(pr)) for p, pr in zip(conn["dst_port"], conn["proto"])]
        for v in PORT_RANGE_VALUES:
            out[f"dst_port_range={v}"] = np.array([r == v for r in ranges], dtype=float)

        for c in CATEGORICAL:
            values = _normalise(conn, c)
            known = values.isin(self.vocabularies[c]).to_numpy()
            for v in self.vocabularies[c]:
                out[f"{c}={v}"] = (values == v).to_numpy(dtype=float)
            out[f"{c}=other"] = (~known).astype(float)

        table = pd.DataFrame([history_counts(h) for h in unique], index=unique, columns=HISTORY_KEYS)
        hist = table.loc[histories.to_numpy()].to_numpy(dtype=float)
        for i, key in enumerate(HISTORY_KEYS):
            out[key] = hist[:, i]

        return pd.DataFrame({name: out[name] for name in self.feature_names}, index=conn.index)

    @classmethod
    def from_spec(cls, spec: dict) -> "FeatureEncoder":
        """Rebuild a fitted encoder from feature_spec.json, so a flow can be encoded without the training data."""
        if str(spec.get("preprocessing_version")) != PREPROCESSING_VERSION:
            raise ValueError(f"feature spec has preprocessing version {spec.get('preprocessing_version')!r}; "
                             f"this code is version {PREPROCESSING_VERSION}")
        enc = cls()
        enc.vocabularies = {c: list(spec["vocabularies"][c]) for c in CATEGORICAL}
        enc.feature_names = list(spec["feature_names"])
        return enc

    def to_spec(self) -> dict:
        return {
            "feature_names": list(self.feature_names),
            "vocabularies": {c: list(v) for c, v in self.vocabularies.items()},
            "port_ranges": {k: list(v) for k, v in PORT_RANGES.items()},
            "history_letters": dict(HISTORY_LETTERS),
            "missing_value_map": {"service": {"-": "none"}},  # raw Zeek value -> one-hot column suffix
            "preprocessing_version": PREPROCESSING_VERSION,
        }
