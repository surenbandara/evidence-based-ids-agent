import pandas as pd
import pytest

from detector.split import assign_splits, cross_class_overlaps, deduplicate, group_key


def frame(**columns) -> pd.DataFrame:
    n = max(len(v) for v in columns.values())
    base = {"proto": ["tcp"] * n, "dst_ip": ["192.168.0.10"] * n, "dst_port": [80] * n,
            "src_ip": ["172.16.0.2"] * n, "src_port": [40000] * n}
    base.update({k: list(v) for k, v in columns.items()})
    return pd.DataFrame(base)


def test_group_key_joins_capture_point_copies():
    c = frame(cls=["syn_flood"] * 3, src_ip=["192.168.0.1", "172.31.0.134", "192.168.0.1"],
              src_port=[7552, 7552, 7553], dst_port=[80, 80, 80])
    k = group_key(c)
    assert k[0] == k[1] and k[0] != k[2]


def test_assign_splits_fractions_and_groups():
    c = frame(cls=["port_scan"] * 100, src_port=list(range(100)))        # 100 single-row groups
    s = assign_splits(c, seed=42)
    assert s.value_counts().to_dict() == {"train": 70, "val": 15, "test": 15}
    c2 = frame(cls=["port_scan"] * 200, src_port=[i // 2 for i in range(200)])  # 100 groups of 2
    s2 = assign_splits(c2, seed=42)
    assert (s2.groupby(group_key(c2)).nunique() == 1).all()


def test_assign_splits_deterministic():
    c = frame(cls=["port_scan"] * 100, src_port=list(range(100)))
    assert assign_splits(c, 42).equals(assign_splits(c, 42))
    assert not assign_splits(c, 42).equals(assign_splits(c, 7))


def test_assign_splits_too_few_groups_raises():
    c = frame(cls=["port_scan"] * 100 + ["ftp_bruteforce"] * 2, src_port=list(range(102)))
    with pytest.raises(ValueError, match="ftp_bruteforce"):
        assign_splits(c, 42)


def test_deduplicate_keeps_earliest_split_per_class():
    X = pd.DataFrame({"a": [1.0, 1.0, 1.0, 2.0, 2.0]})
    y = pd.Series(["syn_flood", "syn_flood", "benign", "port_scan", "port_scan"])
    split = pd.Series(["test", "train", "test", "val", "val"])
    assert deduplicate(X, y, split).tolist() == [False, True, True, True, False]


def test_cross_class_overlaps():
    X = pd.DataFrame({"a": [1.0, 1.0, 2.0]})
    y = pd.Series(["syn_flood", "benign", "benign"])
    assert cross_class_overlaps(X, y) == {"benign|syn_flood": 1}


def test_deduplicate_compares_at_model_precision():
    X = pd.DataFrame({"a": [600.0, 600.00001]})   # equal once cast to float32, as the random forest does
    y = pd.Series(["benign", "benign"])
    assert deduplicate(X, y, pd.Series(["train", "test"])).tolist() == [True, False]


def test_cross_class_overlaps_at_model_precision():
    X = pd.DataFrame({"a": [600.0, 600.00001]})
    assert cross_class_overlaps(X, pd.Series(["syn_flood", "benign"])) == {"benign|syn_flood": 1}
