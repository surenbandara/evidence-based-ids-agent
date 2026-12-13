"""TreeSHAP explanations of the random forest on the probability scale (spec 6.2, explain_prediction)."""
import numpy as np
import shap

from agent.config import SHAP_ADDITIVITY_TOL
from agent.describe import describe_feature
from agent.store import DetectorStore

EXPLAIN_NOTE = ("SHAP values on the probability scale: base value + all contributions = this class's score. "
                "Positive values push this class's score up.")


class Explainer:
    def __init__(self, store: DetectorStore) -> None:
        self.store = store
        self._tree_explainer = None

    def _explainer(self):
        if self._tree_explainer is None:  # built on first use: converting the trees takes a moment
            self._tree_explainer = shap.TreeExplainer(self.store.model)
        return self._tree_explainer

    def explain(self, case_id: str, cls: str | None, top_k: int) -> dict:
        X = self.store.features(case_id)
        explainer = self._explainer()
        values = np.asarray(explainer.shap_values(X, check_additivity=False))  # (1, n_features, n_classes)
        proba = self.store.model.predict_proba(X)[0]
        explained = cls or self.store.classes[int(np.argmax(proba))]
        k = self.store.classes.index(explained)
        contrib = values[0, :, k]
        base = float(np.asarray(explainer.expected_value)[k])
        score = float(proba[k])
        order = np.argsort(-np.abs(contrib), kind="stable")[:top_k]
        top = [{"feature": self.store.feature_names[i], "description": describe_feature(self.store.feature_names[i]),
                "value": float(X.iloc[0, i]), "shap": float(contrib[i])} for i in order]
        return {"case_id": case_id, "explained_class": explained, "output_scale": "probability", "base_value": base,
                "score": score, "top_features": top,
                "rest_sum": float(contrib.sum() - sum(f["shap"] for f in top)),
                "n_features": len(self.store.feature_names),
                "additivity_ok": bool(abs(base + float(contrib.sum()) - score) <= SHAP_ADDITIVITY_TOL),
                "note": EXPLAIN_NOTE}
