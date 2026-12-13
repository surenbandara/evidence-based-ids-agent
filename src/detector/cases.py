"""Label-free case store for the agent, evaluator-only labels, and stored predictions (spec 7.9)."""
import numpy as np
import pandas as pd

from detector.config import AGENT_FIELDS, CLASSES


def _plain(value):
    """numpy scalars -> Python scalars, so records serialise to JSON."""
    return value.item() if hasattr(value, "item") else value


def build_cases(conn: pd.DataFrame, X: pd.DataFrame, pool: pd.Series, seed: int) -> tuple[list[dict], list[dict]]:
    """Give every row with a pool an opaque case ID in shuffled order; labels go to a separate list."""
    selected = conn.index[pool.reindex(conn.index).notna().to_numpy()]
    # conn arrives sorted by class, and the seed is public: start from uid order (random, never shown
    # to the agent) so that inverting the permutation with the seed reveals nothing about the class.
    selected = conn.loc[selected].sort_values("uid", kind="stable").index
    ordered = selected[np.random.default_rng(seed).permutation(len(selected))]
    observed = conn.loc[ordered, list(AGENT_FIELDS)].to_dict(orient="records")
    features = X.loc[ordered].to_numpy(dtype=float)
    cases, labels = [], []
    for k, (i, obs, feats) in enumerate(zip(ordered, observed, features), start=1):
        case_id = f"case-{k:06d}"
        cases.append({"case_id": case_id,
                      "observed": {f: _plain(obs[f]) for f in AGENT_FIELDS},
                      "features": [float(v) for v in feats]})
        labels.append({"case_id": case_id, "true_class": str(conn.at[i, "cls"]), "pool": str(pool.at[i])})
    return cases, labels


def predict_cases(model, cases: list[dict], feature_names: list[str], model_id: str) -> list[dict]:
    """Class scores keyed through model.classes_ (alphabetical), reported in CLASSES order."""
    X = pd.DataFrame([c["features"] for c in cases], columns=feature_names)
    proba = model.predict_proba(X)
    classes = [str(c) for c in model.classes_]
    out = []
    for case, row in zip(cases, proba):
        by_class = dict(zip(classes, (float(p) for p in row)))
        out.append({"case_id": case["case_id"],
                    "predicted_class": classes[int(np.argmax(row))],
                    "class_scores": {c: by_class.get(c, 0.0) for c in CLASSES},
                    "model_id": model_id})
    return out
