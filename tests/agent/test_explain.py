import pytest

from agent.describe import describe_feature
from agent.explain import Explainer
from agent.tools import ArgumentError, Toolbox, run_detector
from tests.agent.conftest import synthetic_case


def test_explain_additivity_and_order(store):
    explainer = Explainer(store)
    for cid in store.case_ids[:10]:
        r = explainer.explain(cid, None, 5)
        assert r["additivity_ok"] and r["output_scale"] == "probability" and r["case_id"] == cid
        assert r["explained_class"] == run_detector(store, cid)["predicted_class"]
        assert r["score"] == pytest.approx(run_detector(store, cid)["class_scores"][r["explained_class"]])
        mags = [abs(f["shap"]) for f in r["top_features"]]
        assert mags == sorted(mags, reverse=True) and len(mags) == 5
        total = r["base_value"] + sum(f["shap"] for f in r["top_features"]) + r["rest_sum"]
        assert total == pytest.approx(r["score"], abs=1e-5)
        assert r["n_features"] == len(store.feature_names)
        assert all(f["description"] for f in r["top_features"])


def test_explain_runner_up_class(artifacts, store):
    cid = synthetic_case(artifacts, "syn_flood")
    r = Explainer(store).explain(cid, "port_scan", 3)
    assert r["explained_class"] == "port_scan" and len(r["top_features"]) == 3 and r["additivity_ok"]


def test_explain_arg_checks(store):
    tb = Toolbox(store)
    cid = store.case_ids[0]
    assert tb.check("explain_prediction", {"case_id": cid}, case_id=cid) == {"case_id": cid, "class": None, "top_k": 5}
    for bad in [{"class": "dos"}, {"top_k": 0}, {"top_k": 9}, {"top_k": "5"}, {"top_k": True}]:
        with pytest.raises(ArgumentError):
            tb.check("explain_prediction", {"case_id": cid, **bad}, case_id=cid)
    r = tb.run("explain_prediction", tb.check("explain_prediction", {"case_id": cid, "class": "benign", "top_k": 2},
                                              case_id=cid))
    assert r["explained_class"] == "benign" and len(r["top_features"]) == 2


def test_describe_feature_covers_all_names(store):
    names = store.feature_names + ["conn_state=REJ", "service=quic,ssl", "proto=other", "dst_port_range=dynamic",
                                   "hist_resp_rst", "hist_flipped"]
    assert all(describe_feature(n) and describe_feature(n) != n for n in names)
    assert "headers included" in describe_feature("src_bytes_per_pkt")
    assert "rejected" in describe_feature("conn_state=REJ").lower()
    assert "SYN" in describe_feature("hist_orig_syn") and "connecting side" in describe_feature("hist_orig_syn")
    assert "responder" in describe_feature("hist_resp_rst")
    assert "not seen in training" in describe_feature("proto=other")
