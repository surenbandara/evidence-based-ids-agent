"""Leakage-limiting split (spec 7.4): copies of one connection stay together; repeated rows are kept once."""
from itertools import combinations

import numpy as np
import pandas as pd

from detector.config import CLASSES, TRAIN_CUTOFF, VAL_CUTOFF

SPLIT_RANK = {"train": 0, "val": 1, "test": 2}


def group_key(conn: pd.DataFrame) -> pd.Series:
    """Capture-point copies share ports but not source IP, so the key leaves src_ip out."""
    parts = [conn[c].astype(str) for c in ("cls", "proto", "dst_ip", "dst_port", "src_port")]
    key = parts[0]
    for p in parts[1:]:
        key = key + "|" + p
    return key


def assign_splits(conn: pd.DataFrame, seed: int) -> pd.Series:
    """Per class, shuffle whole groups and fill train to 70%, validation to 85%, the rest test."""
    keys = group_key(conn)
    split = pd.Series(np.nan, index=conn.index, dtype=object)
    rng = np.random.default_rng(seed)
    for cls in CLASSES:
        mask = (conn["cls"] == cls).to_numpy()
        if not mask.any():
            continue
        sizes = keys[mask].value_counts().sort_index()
        perm = rng.permutation(len(sizes))
        order, size = sizes.index.to_numpy()[perm], sizes.to_numpy()[perm]
        before = np.cumsum(size) - size          # connections already placed when this group is reached
        n = int(mask.sum())
        labels = np.where(before < TRAIN_CUTOFF * n, "train", np.where(before < VAL_CUTOFF * n, "val", "test"))
        if not {"val", "test"} <= set(labels):
            raise ValueError(f"class {cls} has too few groups ({len(sizes)}) to fill validation and test")
        split[mask] = keys[mask].map(dict(zip(order, labels))).to_numpy()
    return split


def deduplicate(X: pd.DataFrame, y: pd.Series, split: pd.Series) -> pd.Series:
    """Keep each (feature vector, class) pair once, in the earliest split: train, then val, then test.

    Vectors are compared at float32, because the random forest casts its input to float32.
    """
    order = split.map(SPLIT_RANK).sort_values(kind="stable").index
    combined = pd.concat([X.astype(np.float32), y.rename("_cls")], axis=1).loc[order]
    return ~combined.duplicated(keep="first").reindex(X.index)


def cross_class_overlaps(X: pd.DataFrame, y: pd.Series) -> dict[str, int]:
    """Number of distinct feature vectors that occur under each pair of classes."""
    combined = pd.concat([X.astype(np.float32), y.rename("_cls")], axis=1).drop_duplicates()
    classes = combined.groupby(list(X.columns), sort=False, dropna=False)["_cls"].agg(frozenset)
    result: dict[str, int] = {}
    for found in classes[classes.map(len) > 1]:
        ordered = sorted(found, key=CLASSES.index)
        for a, b in combinations(ordered, 2):
            result[f"{a}|{b}"] = result.get(f"{a}|{b}", 0) + 1
    return dict(sorted(result.items()))
