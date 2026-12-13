from detector.model import select_decision_tree, select_random_forest
from tests.detector.conftest import separable_data


def test_random_forest_selection():
    X, y = separable_data()
    model, rows = select_random_forest(X[:150], y[:150], X[150:], y[150:], seed=42)
    assert len(rows) == 8
    assert {"params", "val_macro_f1", "n_nodes", "fit_seconds"} <= set(rows[0])
    assert model.class_weight == "balanced" and model.max_features == "sqrt" and model.random_state == 42
    assert all(r["val_macro_f1"] == 1.0 for r in rows)
    assert sum(t.tree_.node_count for t in model.estimators_) == min(r["n_nodes"] for r in rows)  # tie → smallest


def test_decision_tree_selection():
    X, y = separable_data()
    model, rows = select_decision_tree(X[:150], y[:150], X[150:], y[150:], seed=42)
    assert len(rows) == 4 and model.class_weight == "balanced"


def test_selected_models_predict_single_threaded():
    """Parallel predict_proba sums tree votes in thread-completion order, so scores vary in the last bit."""
    X, y = separable_data()
    model, _ = select_random_forest(X[:150], y[:150], X[150:], y[150:], seed=42)
    assert model.n_jobs == 1
