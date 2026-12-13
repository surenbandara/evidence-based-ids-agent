"""Read-only access to the agent-readable detector artifacts (artifacts/detector/, spec 6.2 and 7)."""
import json
from pathlib import Path

import joblib
import pandas as pd

from agent.config import FORBIDDEN_PATH_PART
from detector.io import file_sha256, read_jsonl


class DetectorStore:
    """The trained model, its feature spec, the benign reference and the label-free case store."""

    def __init__(self, detector_dir: Path) -> None:
        detector_dir = Path(detector_dir)
        if FORBIDDEN_PATH_PART in detector_dir.parts:
            raise ValueError(f"refusing to read from an '{FORBIDDEN_PATH_PART}' folder: {detector_dir}")
        meta = json.loads((detector_dir / "model.json").read_text())
        model_path = detector_dir / meta["file"]
        if file_sha256(model_path) != meta["model_id"]:
            raise ValueError(f"model file {model_path} does not match model_id in model.json")
        self.model_id: str = meta["model_id"]
        self.model = joblib.load(model_path)
        self.classes: list[str] = [str(c) for c in self.model.classes_]
        self.feature_names: list[str] = json.loads((detector_dir / "feature_spec.json").read_text())["feature_names"]
        self.reference: dict = json.loads((detector_dir / "benign_reference.json").read_text())
        self._cases = {c["case_id"]: c for c in read_jsonl(detector_dir / "cases.jsonl")}
        self.case_ids: list[str] = list(self._cases)

    def has_case(self, case_id: str) -> bool:
        return case_id in self._cases

    def case(self, case_id: str) -> dict:
        return self._cases[case_id]

    def features(self, case_id: str) -> pd.DataFrame:
        """One row with the training column names, so predict_proba sees what it was fitted on."""
        return pd.DataFrame([self._cases[case_id]["features"]], columns=self.feature_names)
