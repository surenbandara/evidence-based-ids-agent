import pytest

from system.describe import BAND_TEXT, BANDS, CONN_STATES, decode_history, ip_bytes_per_pkt, percentile_band


def test_decode_history():
    assert decode_history("ShAdDaFf")[0] == {"letter": "S", "side": "client", "event": "SYN"}
    assert decode_history("Sr")[1] == {"letter": "r", "side": "server", "event": "RST"}
    assert decode_history("^hA")[0]["side"] is None
    assert decode_history("-") == [] and decode_history("") == []
    assert decode_history("Sx")[1]["event"] == "unknown history letter"
    assert len(decode_history("TT")) == 2


P = {"p1": 10, "p5": 20, "p25": 30, "p50": 40, "p75": 50, "p95": 60, "p99": 70}


@pytest.mark.parametrize("v,band", [(5, "below_p1"), (10, "p1_p5"), (30, "p25_p75"), (40, "p25_p75"),
                                    (65, "p95_p99"), (71, "above_p99"), (25, "p5_p25"), (55, "p75_p95")])
def test_percentile_band(v, band):
    assert percentile_band(v, P) == band


def test_percentile_band_degenerate():
    Z = dict.fromkeys(P, 0.0)
    assert percentile_band(0.0, Z) == "p25_p75" and percentile_band(1.0, Z) == "above_p99"


def test_band_text_covers_bands():
    assert set(BAND_TEXT) == set(BANDS) and all("benign" in t for t in BAND_TEXT.values())


def test_ip_bytes_per_pkt_zero_packets():
    assert ip_bytes_per_pkt(0, 0) == 0.0 and ip_bytes_per_pkt(80, 2) == 40.0


def test_conn_states_cover_zeek():
    assert set(CONN_STATES) == {"S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH",
                                "SHR", "OTH"}
    assert CONN_STATES["REJ"] == "Connection attempt rejected."
