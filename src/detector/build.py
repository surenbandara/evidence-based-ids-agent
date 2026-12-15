"""One command that rebuilds the detector and everything the agent tools need (spec 7.10).

    python -m detector.build --db dataset/Network_Dataset.db --out artifacts --models models/detector --seed 42

Writes the trained detector (model, feature spec, benign reference) to --models, the label-free evaluation flows
(cases, predictions) to <out>/detector/ and evaluator-only files (labels, metrics) to <out>/evaluator/.
"""
import argparse
import logging
import platform
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
import pandas as pd
import sklearn

from detector.cases import build_cases, predict_cases
from detector.config import CLASSES, HARD_CASE_POOL, SEED
from detector.features import FeatureEncoder
from detector.io import file_sha256, write_json, write_jsonl
from detector.load import load_connections
from detector.metrics import evaluate, metrics_markdown, plot_confusion
from detector.model import select_decision_tree, select_random_forest
from detector.reference import benign_reference
from detector.split import assign_splits, cross_class_overlaps, deduplicate, group_key

log = logging.getLogger("detector.build")
SPLITS = ("train", "val", "test")


def fit_on_training(conn: pd.DataFrame, split: pd.Series) -> tuple[FeatureEncoder, dict]:
    """Everything fitted from data (vocabularies, benign reference) sees training rows only."""
    train = conn[(split.reindex(conn.index) == "train").to_numpy()]
    encoder = FeatureEncoder().fit(train)
    reference = benign_reference(train, encoder.transform(train), split.loc[train.index])
    return encoder, reference


def _per_class(cls: pd.Series, mask: pd.Series) -> dict[str, int]:
    return {c: int(((cls == c) & mask).sum()) for c in CLASSES}


def run_build(db_path: Path, out_dir: Path, models_dir: Path, seed: int) -> dict:
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db_path, out_dir, mod = Path(db_path), Path(out_dir), Path(models_dir)
    det, ev = out_dir / "detector", out_dir / "evaluator"
    for d in (det, ev, mod):
        d.mkdir(parents=True, exist_ok=True)

    dataset_sha256 = file_sha256(db_path)
    conn, counts = load_connections(db_path)
    log.info("selected connections: %s", {k: v["connections"] for k, v in counts.items()})

    main_mask = conn["pool"] == "main"
    main = conn[main_mask]
    split = assign_splits(main, seed)
    encoder, reference = fit_on_training(main, split)
    X = encoder.transform(conn)
    y = conn["cls"]
    log.info("encoded %d connections into %d features", len(X), X.shape[1])

    keep = deduplicate(X[main_mask], y[main_mask], split)
    kept = {s: keep & (split == s) for s in SPLITS}
    rows = {s: kept[s][kept[s]].index for s in SPLITS}
    main_cls = main["cls"]
    after_dedup = {c: {s: int((main_cls[kept[s]] == c).sum()) for s in SPLITS} for c in CLASSES}
    for c, sizes in after_dedup.items():
        for s, n in sizes.items():
            if n == 0:
                raise ValueError(f"class {c} has no {s} rows after duplicate removal")
    log.info("after duplicate removal: %s", after_dedup)

    def part(index):
        return X.loc[index], [str(v) for v in y.loc[index]]

    X_tr, y_tr = part(rows["train"])
    X_val, y_val = part(rows["val"])
    X_te, y_te = part(rows["test"])
    test_all = split[split == "test"].index
    X_te_all, y_te_all = part(test_all)

    grid_start = perf_counter()
    rf, rf_grid = select_random_forest(X_tr, y_tr, X_val, y_val, seed=seed)
    dt, dt_grid = select_decision_tree(X_tr, y_tr, X_val, y_val, seed=seed)
    grid_seconds = perf_counter() - grid_start
    chosen = next(r for r in rf_grid if r["params"] == {k: rf.get_params()[k] for k in r["params"]})
    log.info("chosen random forest %s (val macro F1 %.4f)", chosen["params"], chosen["val_macro_f1"])

    metrics = {
        "random_forest/val": evaluate(y_val, list(rf.predict(X_val))),
        "random_forest/test": evaluate(y_te, list(rf.predict(X_te))),
        "random_forest/test_before_dedup": evaluate(y_te_all, list(rf.predict(X_te_all))),
        "decision_tree/val": evaluate(y_val, list(dt.predict(X_val))),
        "decision_tree/test": evaluate(y_te, list(dt.predict(X_te))),
    }
    predict_start = perf_counter()
    rf.predict_proba(X_te)
    predict_seconds_per_flow = (perf_counter() - predict_start) / max(len(X_te), 1)
    single = []
    for i in range(min(200, len(X_te))):  # what one detector-tool call costs
        start = perf_counter()
        rf.predict_proba(X_te.iloc[[i]])
        single.append(perf_counter() - start)
    predict_seconds_single_flow = float(np.median(single))

    model_path = mod / "model.joblib"
    joblib.dump(rf, model_path, compress=3)
    model_id = file_sha256(model_path)

    pool = pd.Series(None, index=conn.index, dtype=object)
    pool[rows["test"]] = "test"
    pool[rows["val"]] = "dev"
    pool[conn.index[conn["pool"] == HARD_CASE_POOL]] = HARD_CASE_POOL
    cases, labels = build_cases(conn, X, pool, seed)
    predictions = predict_cases(rf, cases, encoder.feature_names, model_id)

    write_json(mod / "model.json", {"model_id": model_id, "classes": [str(c) for c in rf.classes_],
                                    "params": rf.get_params(), "file": model_path.name})
    write_json(mod / "feature_spec.json", encoder.to_spec())
    write_json(mod / "benign_reference.json", reference)
    write_jsonl(det / "cases.jsonl", cases)
    write_jsonl(det / "predictions.jsonl", predictions)

    keys = group_key(main)
    data_flow = {
        "selected": counts,
        "split_groups": {c: {s: int(keys[(main_cls == c) & (split == s)].nunique()) for s in SPLITS} for c in CLASSES},
        "split_connections": {c: {s: int(((main_cls == c) & (split == s)).sum()) for s in SPLITS} for c in CLASSES},
        "after_dedup": after_dedup,
        "test_before_dedup": _per_class(main_cls, split == "test"),
        "cross_class_identical_vectors": cross_class_overlaps(X.loc[keep[keep].index], y.loc[keep[keep].index]),
        "cases": {p: int((pool == p).sum()) for p in ("test", "dev", HARD_CASE_POOL)},
    }
    write_jsonl(ev / "labels.jsonl", labels)
    write_json(ev / "metrics.json", metrics)
    (ev / "metrics.md").write_text(metrics_markdown(metrics))
    write_json(ev / "grid_results.json", {"random_forest": rf_grid, "decision_tree": dt_grid})
    write_json(ev / "data_flow.json", data_flow)
    plot_confusion(metrics["random_forest/test"], "Random forest, test set", ev / "confusion_random_forest_test.png")
    plot_confusion(metrics["decision_tree/test"], "Decision tree, test set", ev / "confusion_decision_tree_test.png")

    record = {
        "dataset_path": str(db_path), "dataset_sha256": dataset_sha256, "seed": seed, "model_id": model_id,
        "versions": {"python": platform.python_version(), "numpy": np.__version__, "pandas": pd.__version__,
                     "scikit-learn": sklearn.__version__},
        "started": started, "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "train_seconds": chosen["fit_seconds"], "grid_seconds": grid_seconds,
        "model_file_bytes": model_path.stat().st_size, "predict_seconds_per_flow": predict_seconds_per_flow,
        "predict_seconds_single_flow": predict_seconds_single_flow,
    }
    write_json(ev / "run_record.json", record)
    log.info("done: model_id %s, %d cases", model_id, len(cases))
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the intrusion detector and its case store.")
    parser.add_argument("--db", type=Path, required=True, help="path to Network_Dataset.db")
    parser.add_argument("--out", type=Path, default=Path("artifacts"), help="evaluation data root")
    parser.add_argument("--models", type=Path, default=Path("models/detector"), help="where the detector goes")
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    run_build(args.db, args.out, args.models, args.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
