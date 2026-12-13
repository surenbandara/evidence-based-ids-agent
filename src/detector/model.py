"""Choose the random forest and the comparison decision tree on the validation set (spec 7.5, 7.7)."""
from collections.abc import Callable
from time import perf_counter

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import ParameterGrid
from sklearn.tree import DecisionTreeClassifier

from detector.config import DT_MAX_DEPTHS, RF_GRID
from detector.metrics import evaluate


def _n_nodes(model) -> int:
    trees = getattr(model, "estimators_", None) or [model]
    return int(sum(t.tree_.node_count for t in trees))


def _select(make: Callable[[dict], object], candidates: list[dict], X_train, y_train, X_val, y_val):
    """Fit every candidate on training rows; keep the best validation macro F1, ties to the smaller model."""
    best_key, best_model, rows = None, None, []
    for params in candidates:
        start = perf_counter()
        model = make(params).fit(X_train, y_train)
        seconds = perf_counter() - start
        if "n_jobs" in model.get_params():
            # Train in parallel, but predict single-threaded: parallel predict_proba adds tree votes in
            # thread-completion order, so scores (and rare near-ties) would not be bit-reproducible.
            model.set_params(n_jobs=1)
        f1 = evaluate(list(y_val), list(model.predict(X_val)))["macro"]["f1"]
        n_nodes = _n_nodes(model)
        rows.append({"params": dict(params), "val_macro_f1": f1, "n_nodes": n_nodes, "fit_seconds": seconds})
        key = (round(f1, 4), -n_nodes)
        if best_key is None or key > best_key:
            best_key, best_model = key, model
    return best_model, rows


def select_random_forest(X_train, y_train, X_val, y_val, seed: int, grid: dict | None = None):
    def make(params: dict) -> RandomForestClassifier:
        return RandomForestClassifier(criterion="gini", max_features="sqrt", class_weight="balanced",
                                      random_state=seed, n_jobs=-1, **params)
    return _select(make, list(ParameterGrid(grid or RF_GRID)), X_train, y_train, X_val, y_val)


def select_decision_tree(X_train, y_train, X_val, y_val, seed: int, depths: list | None = None):
    def make(params: dict) -> DecisionTreeClassifier:
        return DecisionTreeClassifier(class_weight="balanced", random_state=seed, **params)
    candidates = [{"max_depth": d} for d in (depths if depths is not None else DT_MAX_DEPTHS)]
    return _select(make, candidates, X_train, y_train, X_val, y_val)
