"""Shared system test helpers: a handful of hand-made flows, a small benign reference and a flow database."""
import json
from pathlib import Path

import pytest

from system.flowdb import build_flow_db

REPO = Path(__file__).parents[2]


def _flow(case_id, proto, service, port, state, history, duration, sp, dp, sib, dib, sb=0.0, db=0.0):
    observed = {"proto": proto, "service": service, "duration": duration, "src_bytes": sb, "dst_bytes": db,
                "missed_bytes": 0, "src_pkts": sp, "dst_pkts": dp, "src_ip_bytes": sib, "dst_ip_bytes": dib,
                "conn_state": state, "history": history, "dst_port": port, "http_requests": 0, "any_get": 0,
                "any_http_error": 0, "any_file": 0, "file_bytes_max": 0.0}
    return {"case_id": case_id, "observed": observed, "features": [duration, sb, db, float(sp), float(dp)]}


FLOWS = [
    _flow("case-000101", "tcp", "-", 27419, "REJ", "SrR", 0.024896, 7, 2, 308, 80),
    _flow("case-000102", "udp", "dns", 53, "SF", "Dd", 0.667524, 6, 6, 468, 2868, 120.0, 2500.0),
    _flow("case-000103", "tcp", "ftp", 21, "SF", "ShAdDaFf", 2.435023, 7, 7, 396, 448, 30.0, 80.0),
    _flow("case-000104", "tcp", "-", 39391, "REJ", "SrR", 0.044994, 7, 2, 308, 80),
    _flow("case-000105", "tcp", "-", 443, "OTH", "RRR", 1.570203, 14, 0, 560, 0),
    _flow("case-000106", "icmp", "-", 0, "OTH", "-", 0.0, 1, 0, 84, 0),
]
OTHER_POOL = [_flow("case-000999", "tcp", "-", 22, "RSTO", "ShR", 0.019967, 6, 2, 256, 88)]

_PCTS = {"p1": 0.0, "p5": 1.0, "p25": 2.0, "p50": 5.0, "p75": 10.0, "p95": 100.0, "p99": 1000.0}
REFERENCE = {
    "n_connections": 1234,
    "numeric": {name: dict(_PCTS) for name in (
        "duration", "src_bytes", "dst_bytes", "missed_bytes", "src_pkts", "dst_pkts", "src_ip_bytes",
        "dst_ip_bytes", "src_bytes_per_pkt", "dst_bytes_per_pkt", "http_requests", "file_bytes_max")},
    "categorical": {
        "proto": {"tcp": 0.5, "udp": 0.45, "icmp": 0.05},
        "service": {"-": 0.4, "dns": 0.3, "ftp": 0.001},
        "conn_state": {"SF": 0.7, "REJ": 0.0003, "OTH": 0.03},
        "dst_port_range": {"well_known": 0.7, "registered": 0.26, "dynamic": 0.0003, "not_applicable": 0.04},
        "history": {"Dd": 0.07},
    },
}


@pytest.fixture
def cases_file(tmp_path) -> Path:
    path = tmp_path / "cases.jsonl"
    path.write_text("".join(json.dumps(c) + "\n" for c in FLOWS + OTHER_POOL))
    return path


@pytest.fixture
def reference_file(tmp_path) -> Path:
    path = tmp_path / "benign_reference.json"
    path.write_text(json.dumps(REFERENCE))
    return path


@pytest.fixture
def flow_db(tmp_path, cases_file) -> Path:
    out = tmp_path / "system_db" / "flows.sqlite"
    build_flow_db(cases_file, [c["case_id"] for c in FLOWS], out, {"pool": "dev"})
    return out


@pytest.fixture(scope="session")
def trained_detector(tmp_path_factory):
    """A real detector build on the synthetic database: (models dir, cases.jsonl, predictions.jsonl)."""
    import random

    from detector.build import run_build
    from tests.detector.conftest import make_network_db, synthetic_rows

    root = tmp_path_factory.mktemp("detector_build")
    db = make_network_db(root / "synthetic.db", synthetic_rows(random.Random(0)))
    run_build(db, root / "artifacts", root / "models", seed=42)
    return root / "models", root / "artifacts" / "detector" / "cases.jsonl", \
        root / "artifacts" / "detector" / "predictions.jsonl"


_SOURCE = {"organisation": "Example Org", "retrieved": "2026-12-14", "licence": "test only"}
TINY_PASSAGES = [
    {"passage_id": "TINY-SYN-01", "source": {**_SOURCE, "title": "SYN flooding", "url": "https://example.org/syn"},
     "text": "A SYN flood sends many SYN segments and never completes the handshake, leaving half-open "
             "connections that exhaust the server's connection backlog. SYN cookies prevent it."},
    {"passage_id": "TINY-SCAN-01", "source": {**_SOURCE, "title": "Port scanning", "url": "https://example.org/scan"},
     "text": "A port scan probes many ports on a host to discover listening services; closed ports answer "
             "with a reset."},
    {"passage_id": "TINY-FTP-01", "source": {**_SOURCE, "title": "Password guessing", "url": "https://example.org/ftp"},
     "text": "Password guessing repeatedly tries passwords against a login service such as FTP; failed "
             "logins return reply code 530. Account lockout prevents it."},
    {"passage_id": "TINY-ZEEK-01",
     "source": {**_SOURCE, "title": "Zeek connection states", "url": "https://example.org/zeek"},
     "text": "In Zeek, the connection state REJ means the connection attempt was rejected by the responder."},
]


@pytest.fixture
def knowledge_file(tmp_path) -> Path:
    path = tmp_path / "knowledge" / "passages.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(p) + "\n" for p in TINY_PASSAGES))
    return path


@pytest.fixture(scope="session")
def llm_system():
    """The real system for the slow LLM checks: (config, Qwen3, the five tools, a tracer writing to runs/llm-test).
    Loaded once for all of them; with --hw-mon each question is also a hardware-monitored run."""
    from system.config import load_config
    from system.hwmon import monitor_from_env
    from system.tools import Tools
    from system.trace import Tracer

    cfg = load_config(REPO / "configs" / "system.json")
    for path in (cfg.db_path, cfg.model_path, cfg.benign_reference_path, cfg.detector_dir / "model.json",
                 cfg.knowledge_path):
        if not path.is_file():
            pytest.skip(f"{path} is missing; run setup.sh, train_model.sh and generate_dataset.sh first")
    from system.llm import LlamaChatModel
    tracer = Tracer(REPO / "runs" / "llm-test", monitor=monitor_from_env(REPO / "runs" / "llm-test"))
    yield cfg, LlamaChatModel.from_config(cfg), Tools.from_config(cfg), tracer
    if tracer.monitor:
        tracer.monitor.close()  # wait for the last question's hardware graphs (./run.sh llm-test --hw-mon)
