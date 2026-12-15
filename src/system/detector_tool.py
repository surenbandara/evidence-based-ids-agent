"""run_detector: the random-forest intrusion detector on flows from the scratchpad.

Input: flow records as query_flows returns them. The detector's 75 features are rebuilt from the flow fields with the
detector's own encoder (models/detector/feature_spec.json), so no stored feature vector is needed.
Output: one JSON object per flow, {"flow_id": ..., "benign": p, "syn_flood": p, "port_scan": p, "ftp_bruteforce": p}.
The scores are the forest's mean per-tree class probabilities: they rank the classes, but are not calibrated.
"""
import json
from pathlib import Path

import joblib
import pandas as pd

from detector.config import CLASSES
from detector.features import FeatureEncoder
from detector.io import file_sha256

TOOL_NAME = "run_detector"
DECIMALS = 4


class DetectorError(ValueError):
    """The detector could not be loaded or run; the message goes back to the model (or stops start-up)."""


class Detector:
    def __init__(self, model_dir: Path) -> None:
        model_dir = Path(model_dir)
        meta = json.loads((model_dir / "model.json").read_text())
        path = model_dir / meta["file"]
        if file_sha256(path) != meta["model_id"]:
            raise DetectorError(f"{path} does not match the model_id in model.json; rerun ./train_model.sh")
        self.model_id = meta["model_id"]
        self.model = joblib.load(path)
        self.encoder = FeatureEncoder.from_spec(json.loads((model_dir / "feature_spec.json").read_text()))
        if list(self.model.feature_names_in_) != self.encoder.feature_names:
            raise DetectorError("feature_spec.json does not list the features the model was trained on")
        self.classes = [str(c) for c in self.model.classes_]

    def predict(self, flows: list[dict]) -> list[dict]:
        if not flows:
            raise DetectorError("no flows to run the detector on")
        try:
            X = self.encoder.transform(pd.DataFrame(flows))
        except KeyError as exc:
            raise DetectorError(f"a flow is missing a field the detector needs: {exc}") from exc
        out = []
        for flow, row in zip(flows, self.model.predict_proba(X)):
            by_class = dict(zip(self.classes, (float(p) for p in row)))
            out.append({"flow_id": flow["flow_id"], **{c: round(by_class.get(c, 0.0), DECIMALS) for c in CLASSES}})
        return out
