"""explain_prediction: TreeSHAP explanations of the detector's verdicts on flows it has scored.

Input: the flows of a query_flows entry and the predictions of the run_detector entry made on those flows, both from
the scratchpad. For each flow, the detector's verdict (its highest class) is explained with shap.TreeExplainer: exact
SHAP values for tree ensembles, path-dependent (no background data: the trees' own training counts are used).

SHAP values are on the detector's score scale: base_value (the forest's average score for that class over its
training data) + the SHAP values of all features = the flow's score for that class. A positive value pushed the
score up, towards the class; a negative one pushed it down, away from it.

The detector's 75 features are grouped back into the flows-table columns they are made from, by adding their SHAP
values (SHAP values add up): the one-hot features conn_state=REJ, conn_state=S0, ... become conn_state; the history
letter counts and server_data_first become history; src_bytes_per_pkt is src_ip_bytes_per_pkt. So each feature the
model is shown is a column it can query, with the flow's own value.

Output: one JSON object per flow, {"flow_id", "class", "score", "base_value", "features": [{"feature", "value",
"shap"}, ...: the TOP_K columns with the largest SHAP values by size], "rest": the SHAP values of the other columns
added up, "all_features": every grouped contribution in descending absolute order}.
"""
import numpy as np
import pandas as pd
import shap

from detector.config import CLASSES

TOOL_NAME = "explain_prediction"
TOP_K = 5
DECIMALS = 4
_RENAMED = {"src_bytes_per_pkt": "src_ip_bytes_per_pkt", "dst_bytes_per_pkt": "dst_ip_bytes_per_pkt",
            "server_data_first": "history"}


class TreeShapError(ValueError):
    """The explanation could not be made; the message goes back to the model."""


def column_of(feature: str) -> str:
    """The flows-table column a detector feature is made from."""
    if feature in _RENAMED:
        return _RENAMED[feature]
    if feature.startswith("hist_"):
        return "history"
    return feature.split("=", 1)[0]


class TreeShap:
    def __init__(self, detector) -> None:
        self.detector = detector
        self.explainer = shap.TreeExplainer(detector.model)
        base = np.atleast_1d(self.explainer.expected_value)
        self.base_value = {c: float(v) for c, v in zip(detector.classes, base)}
        names = detector.encoder.feature_names
        self.columns = list(dict.fromkeys(column_of(n) for n in names))
        # (features x columns) 0/1 matrix: SHAP values of features @ grouping = SHAP values of columns
        self.grouping = np.array([[column_of(n) == c for c in self.columns] for n in names], dtype=float)

    def explain(self, flows: list[dict], predictions: list[dict]) -> list[dict]:
        if [p["flow_id"] for p in predictions] != [f["flow_id"] for f in flows]:
            raise TreeShapError("the detector predictions are not for the flows of that query")
        try:
            X = self.detector.encoder.transform(pd.DataFrame(flows))
        except KeyError as exc:
            raise TreeShapError(f"a flow is missing a field the detector needs: {exc}") from exc
        values = np.asarray(self.explainer.shap_values(X, check_additivity=False))  # (flows, features, classes)
        scores = self.detector.model.predict_proba(X)
        out = []
        for i, (flow, pred) in enumerate(zip(flows, predictions)):
            verdict = max(CLASSES, key=lambda c: pred[c])
            k = self.detector.classes.index(verdict)
            by_column = values[i, :, k] @ self.grouping
            ordered = np.argsort(-np.abs(by_column), kind="stable")
            top = ordered[:TOP_K]
            out.append({
                "flow_id": flow["flow_id"], "class": verdict, "score": round(float(scores[i, k]), DECIMALS),
                "base_value": round(self.base_value[verdict], DECIMALS),
                "features": [{"feature": self.columns[j], "value": flow.get(self.columns[j]),
                              "shap": round(float(by_column[j]), DECIMALS)} for j in top],
                "rest": round(float(by_column.sum() - by_column[top].sum()), DECIMALS),
                "all_features": [{"feature": self.columns[j], "value": flow.get(self.columns[j]),
                                  "shap": round(float(by_column[j]), DECIMALS)} for j in ordered]})
        return out
