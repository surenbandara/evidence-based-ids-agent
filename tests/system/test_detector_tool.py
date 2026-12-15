import json
import shutil

import pytest

from detector.config import CLASSES
from system.config import ROOT
from system.detector_tool import Detector, DetectorError
from system.flowdb import build_flow_db
from system.query_tool import FlowQuery
from tests.system.conftest import REFERENCE


def _jsonl(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_predictions_from_queried_flows_match_the_build(trained_detector, tmp_path):
    """The tool rebuilds the detector's input from the flow fields alone; its scores equal the stored ones."""
    models, cases_path, preds_path = trained_detector
    cases = _jsonl(cases_path)[:40]
    db = tmp_path / "flows.sqlite"
    build_flow_db(cases_path, [c["case_id"] for c in cases], db, {"pool": "dev"})
    flows = FlowQuery(db, REFERENCE, 2.0).run("1 = 1", 10)["flows"]
    out = Detector(models).predict(flows)
    stored = {p["case_id"]: p["class_scores"] for p in _jsonl(preds_path)}
    assert [o["flow_id"] for o in out] == [f["flow_id"] for f in flows]
    for o in out:
        assert list(o) == ["flow_id", *CLASSES]
        assert all(o[c] == pytest.approx(stored[o["flow_id"]][c], abs=5e-5) for c in CLASSES)
        assert sum(o[c] for c in CLASSES) == pytest.approx(1.0, abs=1e-3)


def test_a_changed_model_file_is_refused(trained_detector, tmp_path):
    models, _, _ = trained_detector
    copy = tmp_path / "models"
    shutil.copytree(models, copy)
    with (copy / "model.joblib").open("ab") as fh:
        fh.write(b"x")
    with pytest.raises(DetectorError, match="model_id"):
        Detector(copy)


def test_a_flow_without_a_needed_field_is_an_error(trained_detector):
    models, _, _ = trained_detector
    with pytest.raises(DetectorError, match="missing a field"):
        Detector(models).predict([{"flow_id": "case-000001", "proto": "tcp"}])


def test_no_flows_is_an_error(trained_detector):
    with pytest.raises(DetectorError, match="no flows"):
        Detector(trained_detector[0]).predict([])


REAL_MODELS = ROOT / "models" / "detector"
REAL_DB = ROOT / "system_db" / "flows.sqlite"
REAL_PREDS = ROOT / "artifacts" / "detector" / "predictions.jsonl"


@pytest.mark.skipif(not (REAL_MODELS.is_dir() and REAL_DB.is_file() and REAL_PREDS.is_file()),
                    reason="needs train_model.sh and generate_dataset.sh output")
def test_real_detector_on_real_flows_matches_its_stored_predictions():
    reference = json.loads((REAL_MODELS / "benign_reference.json").read_text())
    tool = FlowQuery(REAL_DB, reference, 2.0)
    stored = {p["case_id"]: p["class_scores"] for p in _jsonl(REAL_PREDS)}
    detector = Detector(REAL_MODELS)
    for where in ["conn_state = 'REJ'", "service = 'ftp'", "proto = 'udp'", "dst_port = 443", "duration > 100"]:
        flows = tool.run(where, 10)["flows"]
        for o in detector.predict(flows):
            assert all(o[c] == pytest.approx(stored[o["flow_id"]][c], abs=5e-5) for c in CLASSES)
