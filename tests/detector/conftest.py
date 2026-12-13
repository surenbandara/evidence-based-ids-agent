"""Shared test helpers: a synthetic `network_data` database with the real schema."""
import itertools
import random
import sqlite3
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from detector.config import CLASSES, CONNECTION_COLUMNS

SCHEMA = """CREATE TABLE "network_data" (
"uid" TEXT, "src_ip" TEXT, "src_port" INTEGER, "dst_ip" TEXT, "dst_port" INTEGER,
"proto" TEXT, "service" TEXT, "duration" REAL, "src_bytes" REAL, "dst_bytes" REAL,
"conn_state" TEXT, "missed_bytes" INTEGER, "history" TEXT, "src_pkts" INTEGER,
"src_ip_bytes" INTEGER, "dst_pkts" INTEGER, "dst_ip_bytes" INTEGER, "ip_proto" INTEGER,
"http_trans_depth" INTEGER, "attack_category" TEXT, "attack_type" TEXT,
"files_total_bytes" REAL, "is_GET_mthd" INTEGER, "http_status_error" INTEGER,
"is_file_transfered" INTEGER, "traffic_type" INTEGER)"""

COLUMNS = ["uid", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "service", "duration",
           "src_bytes", "dst_bytes", "conn_state", "missed_bytes", "history", "src_pkts",
           "src_ip_bytes", "dst_pkts", "dst_ip_bytes", "ip_proto", "http_trans_depth",
           "attack_category", "attack_type", "files_total_bytes", "is_GET_mthd",
           "http_status_error", "is_file_transfered", "traffic_type"]

DEFAULTS = {
    "src_ip": "172.16.0.2", "src_port": 40000, "dst_ip": "192.168.0.10", "dst_port": 80,
    "proto": "tcp", "service": "-", "duration": 0.0001, "src_bytes": 0.0, "dst_bytes": 0.0,
    "conn_state": "REJ", "missed_bytes": 0, "history": "Sr", "src_pkts": 1, "src_ip_bytes": 40,
    "dst_pkts": 1, "dst_ip_bytes": 40, "ip_proto": 6, "http_trans_depth": 0,
    "attack_category": "dos", "attack_type": "syn", "files_total_bytes": 0.0, "is_GET_mthd": 0,
    "http_status_error": 0, "is_file_transfered": 0, "traffic_type": 1,
}

_uids = itertools.count()


def row(**overrides) -> dict:
    """A full 26-column network_data row; any column can be overridden."""
    r = dict(DEFAULTS)
    r["uid"] = f"U{next(_uids)}"
    r.update(overrides)
    return r


def make_network_db(path: Path, rows: list[dict]) -> Path:
    con = sqlite3.connect(path)
    con.execute(SCHEMA)
    con.executemany(f"INSERT INTO network_data VALUES ({','.join('?' * len(COLUMNS))})",
                    [[r[c] for c in COLUMNS] for r in rows])
    con.commit()
    con.close()
    return path


HTTP_SUMMARY = {"http_requests": 0, "any_get": 0, "any_http_error": 0, "any_file": 0, "file_bytes_max": 0.0}


def conn_frame(**columns) -> pd.DataFrame:
    """A frame shaped like load_connections output; given columns replace the defaults."""
    n = max((len(v) for v in columns.values()), default=1)
    base = {"uid": [f"u{i}" for i in range(n)], "cls": ["syn_flood"] * n, "pool": ["main"] * n}
    for c in CONNECTION_COLUMNS:
        base[c] = [DEFAULTS[c]] * n
    for c, v in HTTP_SUMMARY.items():
        base[c] = [v] * n
    for c, v in columns.items():
        base[c] = list(v) if len(v) == n else list(v) * n
    return pd.DataFrame(base)


def separable_data(n: int = 200, seed: int = 0) -> tuple[pd.DataFrame, pd.Series]:
    """Four classes that every model separates perfectly on one column `f`."""
    rng = np.random.default_rng(seed)
    labels = [CLASSES[i % 4] for i in range(n)]
    X = pd.DataFrame({"f": [CLASSES.index(c) * 10 + rng.random() for c in labels]})
    return X, pd.Series(labels)


def synthetic_rows(rnd: random.Random) -> list[dict]:
    rows = []
    for i in range(60):  # syn flood: refused or half-open SYNs to service ports
        pk = rnd.choice([1, 2])
        rows.append(row(attack_type="syn", src_port=10000 + i, dst_port=rnd.choice([80, 123]),
                        duration=rnd.uniform(1e-5, 5e-4), src_pkts=pk, dst_pkts=pk,
                        src_ip_bytes=40 * pk, dst_ip_bytes=40 * pk))
    for i in range(60):  # port scan: refused probes to high ports
        rows.append(row(attack_type="portscan_tcp", attack_category="probe", src_port=20000 + i,
                        dst_port=rnd.randint(1024, 65535), duration=rnd.uniform(1e-5, 5e-4)))
    for i in range(60):  # FTP brute force: short complete sessions to port 21
        pk = rnd.randint(7, 14)
        rows.append(row(attack_type="ftp", attack_category="bruteforce", src_port=30000 + i,
                        dst_port=21, service="ftp", conn_state="SF", history="ShAdDaFf",
                        duration=rnd.uniform(1, 5), src_bytes=float(rnd.randint(50, 200)),
                        dst_bytes=float(rnd.randint(100, 400)), src_pkts=pk, dst_pkts=pk,
                        src_ip_bytes=60 * pk, dst_ip_bytes=64 * pk))
    for i in range(60):  # benign: Internet sessions
        tcp = rnd.random() < 0.7
        rows.append(row(attack_type="benign", attack_category="benign", traffic_type=0,
                        src_port=40000 + i, dst_ip="1.2.3.4", dst_port=443 if tcp else 53,
                        proto="tcp" if tcp else "udp", ip_proto=6 if tcp else 17,
                        service="ssl" if tcp else "dns", conn_state="SF",
                        history="ShADadFf" if tcp else "Dd", duration=rnd.uniform(0.01, 60),
                        src_bytes=float(rnd.randint(100, 5000)), dst_bytes=float(rnd.randint(100, 90000)),
                        src_pkts=rnd.randint(2, 80), dst_pkts=rnd.randint(2, 120),
                        src_ip_bytes=rnd.randint(200, 9000), dst_ip_bytes=rnd.randint(200, 99000)))
    for i in range(5):  # benign HTTP connections cross-joined 2 requests x 2 files
        uid, dur = f"BX{i}", rnd.uniform(1, 30)
        for depth in (1, 2):
            for fb in (100.0, 200.0):
                rows.append(row(uid=uid, attack_type="benign", attack_category="benign", traffic_type=0,
                                src_port=45000 + i, dst_ip="5.6.7.8", dst_port=80, service="http",
                                conn_state="SF", history="ShADadFf", duration=dur, src_bytes=300.0,
                                dst_bytes=5000.0, src_pkts=10, dst_pkts=12, src_ip_bytes=820,
                                dst_ip_bytes=5600, http_trans_depth=depth, files_total_bytes=fb,
                                is_GET_mthd=1, is_file_transfered=1))
    for i in range(10):  # FTP refusals to port 6969: hard-case pool
        rows.append(row(attack_type="ftp", attack_category="bruteforce", src_port=31000 + i,
                        dst_port=6969, duration=rnd.uniform(1e-5, 5e-4)))
    for i in range(10):  # capture-point copies of syn flows: same ports, doubled packets
        rows.append(row(attack_type="syn", src_ip="172.31.0.134", src_port=10000 + i,
                        dst_port=rows[i]["dst_port"], duration=rows[i]["duration"] + 1e-6,
                        src_pkts=2 * rows[i]["src_pkts"], dst_pkts=2 * rows[i]["dst_pkts"],
                        src_ip_bytes=2 * rows[i]["src_ip_bytes"], dst_ip_bytes=2 * rows[i]["dst_ip_bytes"]))
    return rows


@pytest.fixture
def synthetic_db(tmp_path) -> Path:
    return make_network_db(tmp_path / "synthetic.db", synthetic_rows(random.Random(0)))
