import json

import pandas as pd

from detector.config import REFERENCE_NUMERIC
from detector.features import FeatureEncoder
from detector.reference import benign_reference
from tests.detector.conftest import conn_frame


def small_split_example():
    """20 benign train, 5 benign val (one extreme duration), 5 syn_flood train."""
    durations = [float(i) for i in range(20)] + [1.0, 2.0, 3.0, 4.0, 1e6] + [0.0001] * 5
    conn = conn_frame(
        cls=["benign"] * 25 + ["syn_flood"] * 5,
        duration=durations,
        service=["dns"] * 10 + ["-"] * 10 + ["dns"] * 5 + ["-"] * 5,
        history=["Dd"] * 10 + ["Sr"] * 10 + ["Dd"] * 5 + ["Sr"] * 5,
        dst_port=[53] * 10 + [80] * 10 + [53] * 5 + [80] * 5,
    )
    split = pd.Series(["train"] * 20 + ["val"] * 5 + ["train"] * 5)
    X = FeatureEncoder().fit(conn).transform(conn)
    return conn, X, split


def test_reference_uses_training_benign_only():
    conn, X, split = small_split_example()
    full = benign_reference(conn, X, split)
    only_train = split == "train"
    assert full == benign_reference(conn[only_train], X[only_train], split[only_train])
    assert full["n_connections"] == 20
    assert full["numeric"]["duration"]["p99"] < 1e6


def test_reference_contents():
    conn, X, split = small_split_example()
    ref = benign_reference(conn, X, split)
    assert set(ref["numeric"]) == set(REFERENCE_NUMERIC)
    assert set(ref["numeric"]["duration"]) == {"p1", "p5", "p25", "p50", "p75", "p95", "p99"}
    for shares in ref["categorical"].values():
        assert abs(sum(shares.values()) - 1.0) < 1e-9
    assert ref["categorical"]["history"]["Sr"] == 0.5
    assert ref["categorical"]["service"] == {"-": 0.5, "dns": 0.5}   # keyed by the raw value the agent sees
    json.dumps(ref)   # must be serialisable
