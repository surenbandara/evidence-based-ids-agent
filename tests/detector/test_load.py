from pathlib import Path

import pytest

from detector.load import load_connections
from tests.detector.conftest import make_network_db, row


def test_selection_rules(tmp_path):
    db = make_network_db(tmp_path / "n.db", [
        row(uid="k1", attack_type="syn"),                                        # kept: syn_flood
        row(uid="d1", attack_type="syn", dst_ip="192.168.0.1"),                  # dropped: not to Edge Server
        row(uid="d2", attack_type="portscan_tcp", proto="icmp"),                 # dropped: not tcp
        row(uid="k2", attack_type="portscan_tcp", dst_port=51234),               # kept: port_scan
        row(uid="k3", attack_type="ftp", dst_port=21, history="ShAdDaFf", conn_state="SF"),  # kept: ftp_bruteforce
        row(uid="h1", attack_type="ftp", dst_port=6969),                         # hard-case pool
        row(uid="d3", attack_type="ftp", proto="udp", dst_port=21),              # dropped
        row(uid="k4", attack_type="benign", dst_ip="1.2.3.4", traffic_type=0),   # kept: benign
    ])
    conn, counts = load_connections(db)
    got = {r.uid: (r.cls, r.pool) for r in conn.itertuples()}
    assert got == {"k1": ("syn_flood", "main"), "k2": ("port_scan", "main"),
                   "k3": ("ftp_bruteforce", "main"), "h1": ("ftp_bruteforce", "hard_case_ftp_6969"),
                   "k4": ("benign", "main")}
    assert counts["hard_case_ftp_6969"] == {"rows": 1, "connections": 1}


def test_collapse_summarises_cross_joined_http(tmp_path):
    rows = [row(uid="b1", attack_type="benign", dst_ip="1.2.3.4", traffic_type=0, service="http",
                http_trans_depth=d, files_total_bytes=fb, is_GET_mthd=1, is_file_transfered=1)
            for d in (1, 2, 3) for fb in (500.0, 900.0)]
    conn, counts = load_connections(make_network_db(tmp_path / "n.db", rows))
    assert len(conn) == 1
    r = conn.iloc[0]
    assert (r.http_requests, r.any_get, r.any_http_error, r.any_file, r.file_bytes_max) == (3, 1, 0, 1, 900.0)
    assert counts["benign"] == {"rows": 6, "connections": 1}


def test_inconsistent_uid_raises(tmp_path):
    db = make_network_db(tmp_path / "n.db", [row(uid="x", history="Sr"), row(uid="x", history="Sh")])
    with pytest.raises(ValueError, match="x"):
        load_connections(db)


REAL_DB = Path(__file__).resolve().parents[2] / "dataset" / "Network_Dataset.db"


@pytest.mark.skipif(not REAL_DB.exists(), reason="real dataset not present")
def test_real_db_selection_counts():
    _, counts = load_connections(REAL_DB)
    assert counts == {
        "benign": {"rows": 170865, "connections": 52569},
        "syn_flood": {"rows": 489834, "connections": 489834},
        "port_scan": {"rows": 77131, "connections": 77131},
        "ftp_bruteforce": {"rows": 7233, "connections": 7233},
        "hard_case_ftp_6969": {"rows": 1018, "connections": 1018},
    }
