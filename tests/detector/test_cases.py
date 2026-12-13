import json
import random
import re
import string

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from detector.cases import build_cases, predict_cases
from detector.config import AGENT_FIELDS, CASE_FORBIDDEN, CLASSES, HARD_CASE_POOL
from detector.features import FeatureEncoder
from detector.io import read_jsonl, write_jsonl
from tests.detector.conftest import conn_frame, separable_data


def case_example(n_per_class: int):
    """Rows sorted by class; pools cycle through test, dev, hard case and None (excluded)."""
    n = n_per_class * len(CLASSES)
    conn = conn_frame(cls=[c for c in CLASSES for _ in range(n_per_class)],
                      duration=[i / 1000 for i in range(n)], dst_port=[80 + i for i in range(n)])
    X = FeatureEncoder().fit(conn).transform(conn)
    pool = pd.Series(["test", "dev", HARD_CASE_POOL, None] * (n // 4), dtype=object)
    return conn, X, pool


def test_case_store_hides_labels_and_order():
    conn, X, pool = case_example(n_per_class=75)
    cases, labels = build_cases(conn, X, pool, seed=42)
    assert len(cases) == len(labels) == pool.notna().sum()
    for c in cases:
        assert re.fullmatch(r"case-\d{6}", c["case_id"])
        assert set(c["observed"]) == set(AGENT_FIELDS) and not set(c) & CASE_FORBIDDEN
        assert not set(c["observed"]) & CASE_FORBIDDEN
        assert "dst_port" in c["observed"] and len(c["features"]) == X.shape[1]
        json.dumps(c)
    true_in_id_order = [lab["true_class"] for lab in labels]
    assert true_in_id_order != sorted(true_in_id_order, key=CLASSES.index)
    assert [c["case_id"] for c in cases] == [lab["case_id"] for lab in labels]
    assert {lab["pool"] for lab in labels} == {"test", "dev", HARD_CASE_POOL}
    assert build_cases(conn, X, pool, seed=42) == (cases, labels)


def test_predict_cases_maps_scores_by_model_classes():
    X, y = separable_data()                    # from conftest; alphabetical order ≠ CLASSES order
    model = RandomForestClassifier(n_estimators=10, random_state=0).fit(X, y)
    cases = [{"case_id": f"case-{i:06d}", "features": X.iloc[i].tolist()} for i in range(len(X))]
    preds = predict_cases(model, cases, list(X.columns), model_id="abc")
    expected = model.predict(X)
    for p, e in zip(preds, expected):
        assert p["predicted_class"] == e == max(p["class_scores"], key=p["class_scores"].get)
        assert set(p["class_scores"]) == set(CLASSES) and p["model_id"] == "abc"
        assert abs(sum(p["class_scores"].values()) - 1.0) < 1e-9
        json.dumps(p)


def test_jsonl_roundtrip_is_exact(tmp_path):
    recs = [{"x": 0.1 + 0.2, "y": [1.0e-05, 3]}]
    write_jsonl(tmp_path / "a.jsonl", recs)
    assert read_jsonl(tmp_path / "a.jsonl") == recs


def test_case_ids_cannot_be_inverted_with_the_seed():
    """Knowing the seed and that rows arrive class-sorted must not reveal the class of a case ID."""
    conn, X, pool = case_example(n_per_class=75)
    rnd = random.Random(1)
    conn["uid"] = ["C" + "".join(rnd.choices(string.ascii_letters + string.digits, k=17)) for _ in range(len(conn))]
    _, labels = build_cases(conn, X, pool, seed=42)
    selected = conn.index[pool.notna().to_numpy()]
    guess = selected[np.random.default_rng(42).permutation(len(selected))]
    accuracy = np.mean([conn.at[i, "cls"] == lab["true_class"] for i, lab in zip(guess, labels)])
    assert accuracy < 0.5
