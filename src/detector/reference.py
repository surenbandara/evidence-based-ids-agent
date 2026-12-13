"""What normal traffic looks like, from training benign connections only (spec 7.6)."""
import numpy as np
import pandas as pd

from detector.config import REFERENCE_NUMERIC, REFERENCE_PERCENTILES
from detector.features import port_range


def _shares(values: pd.Series) -> dict[str, float]:
    counts = values.astype(str).value_counts()
    return {str(k): float(v) / float(counts.sum()) for k, v in counts.sort_index().items()}


def benign_reference(conn: pd.DataFrame, X: pd.DataFrame, split: pd.Series) -> dict:
    """Percentiles of numeric features and shares of categorical values among training benign connections.

    `X` is the encoded frame for the same rows as `conn`, one row per connection, before duplicate removal.
    """
    mask = (conn["cls"] == "benign") & (split == "train")
    rows, feats = conn[mask], X[mask]
    numeric = {}
    for name in REFERENCE_NUMERIC:
        values = np.percentile(feats[name].to_numpy(dtype=float), REFERENCE_PERCENTILES)
        numeric[name] = {f"p{p}": float(v) for p, v in zip(REFERENCE_PERCENTILES, values)}
    ranges = pd.Series([port_range(int(p), str(pr)) for p, pr in zip(rows["dst_port"], rows["proto"])])
    categorical = {
        "proto": _shares(rows["proto"]),
        "service": _shares(rows["service"]),  # raw Zeek values, as in the case store
        "conn_state": _shares(rows["conn_state"]),
        "dst_port_range": _shares(ranges),
        "history": _shares(rows["history"]),
    }
    return {"n_connections": int(mask.sum()), "numeric": numeric, "categorical": categorical}
