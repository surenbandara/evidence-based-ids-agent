import pytest

from detector.config import CLASSES
from system.detector_tool import Detector
from system.flowdb import COLUMNS, build_flow_db
from system.query_tool import FlowQuery
from system.explain_tool import TOP_K, TreeShap, TreeShapError, column_of
from tests.system.test_detector_tool import REAL_DB, REAL_MODELS, _jsonl


@pytest.fixture
def scored(trained_detector, tmp_path):
    """Ten queried flows, the detector, and its predictions for them."""
    models, cases_path, _ = trained_detector
    db = tmp_path / "flows.sqlite"
    build_flow_db(cases_path, [c["case_id"] for c in _jsonl(cases_path)[:40]], db, {"pool": "dev"})
    flows = FlowQuery(db, 2.0).run("1 = 1", 10)["flows"]
    detector = Detector(models)
    return detector, flows, detector.predict(flows)


def _adds_up(explanations, predictions):
    for o, p in zip(explanations, predictions):
        assert list(o) == ["flow_id", "class", "score", "base_value", "features", "rest", "all_features"]
        # every grouped contribution, strongest first; they add up without rest
        assert o["all_features"][:len(o["features"])] == o["features"]
        assert o["base_value"] + sum(f["shap"] for f in o["all_features"]) == pytest.approx(o["score"], abs=1e-3)
        assert o["flow_id"] == p["flow_id"]
        assert o["class"] == max(CLASSES, key=lambda c: p[c])  # the detector's verdict is what gets explained
        assert o["score"] == pytest.approx(p[o["class"]], abs=1e-4)
        # SHAP adds up: base value + every contribution = the detector's score for that class
        total = o["base_value"] + sum(f["shap"] for f in o["features"]) + o["rest"]
        assert total == pytest.approx(o["score"], abs=1e-3)


def test_each_flow_is_explained_for_the_detectors_verdict(scored):
    detector, flows, preds = scored
    out = TreeShap(detector).explain(flows, preds)
    assert [o["flow_id"] for o in out] == [f["flow_id"] for f in flows]
    _adds_up(out, preds)


def test_features_are_flow_table_columns_with_the_flows_own_values(scored):
    detector, flows, preds = scored
    for o, flow in zip(TreeShap(detector).explain(flows, preds), flows):
        assert 0 < len(o["features"]) <= TOP_K
        sizes = [abs(f["shap"]) for f in o["features"]]
        assert sizes == sorted(sizes, reverse=True)  # strongest first
        assert len({f["feature"] for f in o["features"]}) == len(o["features"])
        for f in o["features"]:
            assert list(f) == ["feature", "value", "shap"]
            assert f["feature"] in COLUMNS and f["value"] == flow[f["feature"]]


@pytest.mark.parametrize("name, column", [
    ("duration", "duration"), ("any_get", "any_get"),
    ("src_bytes_per_pkt", "src_ip_bytes_per_pkt"), ("dst_bytes_per_pkt", "dst_ip_bytes_per_pkt"),
    ("conn_state=REJ", "conn_state"), ("service=quic,ssl", "service"), ("proto=other", "proto"),
    ("dst_port_range=dynamic", "dst_port_range"),
    ("hist_orig_syn", "history"), ("hist_flipped", "history"), ("server_data_first", "history"),
])
def test_detector_features_map_to_flow_table_columns(name, column):
    assert column_of(name) == column


def test_every_detector_feature_has_a_column(trained_detector):
    assert {column_of(n) for n in Detector(trained_detector[0]).encoder.feature_names} <= set(COLUMNS)


def test_predictions_for_other_flows_are_refused(scored):
    detector, flows, preds = scored
    with pytest.raises(TreeShapError, match="are not for the flows"):
        TreeShap(detector).explain(flows[:2], preds[1:3])


@pytest.mark.skipif(not (REAL_MODELS.is_dir() and REAL_DB.is_file()),
                    reason="needs models/detector and system_db (train_model.sh, generate_dataset.sh)")
def test_real_treeshap_adds_up_to_the_real_detectors_scores():
    tool = FlowQuery(REAL_DB, 2.0)
    flows = [f for where in ("conn_state = 'REJ'", "service = 'ftp'", "proto = 'udp'", "conn_state = 'S0'")
             for f in tool.run(where, 5)["flows"]]
    detector = Detector(REAL_MODELS)
    preds = detector.predict(flows)
    out = TreeShap(detector).explain(flows, preds)
    _adds_up(out, preds)
    assert len({o["class"] for o in out}) > 1
    assert all(o["base_value"] == pytest.approx(0.25, abs=0.01) for o in out)  # the classes were balanced
