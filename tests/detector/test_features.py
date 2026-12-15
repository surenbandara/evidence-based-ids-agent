import numpy as np
import pytest

from detector.config import MODEL_FORBIDDEN
from detector.features import FeatureEncoder, history_counts, port_range, server_data_first
from tests.detector.conftest import conn_frame


@pytest.mark.parametrize("port,proto,expected", [
    (80, "tcp", "well_known"), (1023, "tcp", "well_known"), (1024, "tcp", "registered"),
    (49151, "udp", "registered"), (49152, "tcp", "dynamic"), (53, "udp", "well_known"),
    (8, "icmp", "not_applicable"), (0, "unknown_transport", "not_applicable")])
def test_port_range(port, proto, expected):
    assert port_range(port, proto) == expected


def test_history_counts():
    h = history_counts("ShADadFf")
    assert len(h) == 25
    assert {k for k, v in h.items() if v} == {"hist_orig_syn", "hist_resp_synack", "hist_orig_ack", "hist_orig_data",
                                              "hist_resp_ack", "hist_resp_data", "hist_orig_fin", "hist_resp_fin"}
    assert history_counts("TT")["hist_orig_retrans"] == 2
    assert history_counts("^Sr")["hist_flipped"] == 1
    assert sum(history_counts("-").values()) == 0
    assert sum(history_counts("").values()) == 0
    assert sum(history_counts("Sx").values()) == 1   # unknown 'x' ignored


@pytest.mark.parametrize("history,expected", [("ShAdDaFf", 1), ("ShADadFf", 0), ("ShAdaFf", 1), ("Sr", 0), ("-", 0)])
def test_server_data_first(history, expected):
    assert server_data_first(history) == expected


def test_unseen_category_maps_to_other():
    enc = FeatureEncoder().fit(conn_frame(service=["-", "http"]))
    X = enc.transform(conn_frame(service=["gtpv1"]))
    assert list(X.columns) == enc.feature_names
    assert X.loc[0, "service=other"] == 1.0 and X.loc[0, "service=none"] == 0.0


def test_zero_packets_give_zero_ratio():
    X = FeatureEncoder().fit(conn_frame()).transform(
        conn_frame(src_pkts=[0], src_ip_bytes=[0], dst_pkts=[0], dst_ip_bytes=[0]))
    assert X.loc[0, "src_bytes_per_pkt"] == 0.0 and X.loc[0, "dst_bytes_per_pkt"] == 0.0
    assert np.isfinite(X.to_numpy()).all()


def test_no_forbidden_columns_and_port_range_onehot():
    enc = FeatureEncoder().fit(conn_frame())
    assert not set(enc.feature_names) & MODEL_FORBIDDEN
    assert [c for c in enc.feature_names if c.startswith("dst_port_range=")] == [
        "dst_port_range=well_known", "dst_port_range=registered", "dst_port_range=dynamic",
        "dst_port_range=not_applicable"]


def test_spec_records_missing_value_mapping():
    """Cases show raw Zeek values ('-'); the encoder's one-hot name is 'none'. The spec links the two."""
    spec = FeatureEncoder().fit(conn_frame(service=["-", "http"])).to_spec()
    assert spec["missing_value_map"] == {"service": {"-": "none"}}


def test_from_spec_rebuilds_the_same_encoder():
    fitted = FeatureEncoder().fit(conn_frame(service=["-", "http", "dns"], conn_state=["SF", "REJ", "S0"]))
    rebuilt = FeatureEncoder.from_spec(fitted.to_spec())
    new = conn_frame(service=["gtpv1", "dns", "-"], conn_state=["REJ", "OTH", "SF"])
    assert rebuilt.feature_names == fitted.feature_names
    assert rebuilt.transform(new).equals(fitted.transform(new))


def test_from_spec_refuses_another_preprocessing_version():
    spec = {**FeatureEncoder().fit(conn_frame()).to_spec(), "preprocessing_version": "0"}
    with pytest.raises(ValueError, match="preprocessing"):
        FeatureEncoder.from_spec(spec)
