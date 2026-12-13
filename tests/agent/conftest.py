"""Shared agent test helpers: a synthetic detector build, a tiny knowledge corpus and config factories."""
import random
from dataclasses import replace
from pathlib import Path

import pytest

from agent.config import load_config
from detector.build import run_build
from detector.io import read_jsonl, write_jsonl
from tests.detector.conftest import make_network_db, synthetic_rows

REPO = Path(__file__).parents[2]

_SOURCE = {"organisation": "Test", "retrieved": "2026-12-14", "licence": "test fixture"}
TINY_PASSAGES = [
    {"passage_id": "TINY-SYN-01",
     "source": {**_SOURCE, "title": "SYN flooding", "url": "https://example.org/syn"},
     "text": "A SYN flood sends many SYN segments and never completes the handshake, leaving half-open "
             "connections that exhaust the server's connection backlog."},
    {"passage_id": "TINY-SCAN-01",
     "source": {**_SOURCE, "title": "Port scanning", "url": "https://example.org/scan"},
     "text": "A port scan probes many ports on a host to discover listening services; closed ports answer "
             "with a reset."},
    {"passage_id": "TINY-FTP-01",
     "source": {**_SOURCE, "title": "Password guessing", "url": "https://example.org/ftp"},
     "text": "Password guessing repeatedly tries passwords against a login service such as FTP; failed "
             "logins return reply code 530."},
    {"passage_id": "TINY-ZEEK-01",
     "source": {**_SOURCE, "title": "Zeek connection states", "url": "https://example.org/zeek"},
     "text": "In Zeek, the connection state REJ means the connection attempt was rejected by the responder."},
]


@pytest.fixture(scope="session")
def artifacts(tmp_path_factory) -> Path:
    """A detector build on the synthetic database: <root>/detector and <root>/evaluator."""
    root = tmp_path_factory.mktemp("agent_artifacts")
    db = make_network_db(root / "synthetic.db", synthetic_rows(random.Random(0)))
    run_build(db, root / "out", seed=42)
    return root / "out"


@pytest.fixture
def knowledge_file(tmp_path) -> Path:
    path = tmp_path / "passages.jsonl"
    write_jsonl(path, TINY_PASSAGES)
    return path


@pytest.fixture
def make_config(artifacts, knowledge_file, tmp_path):
    """The efficient configuration pointed at the synthetic build; `budgets=` takes a dict of fields to change."""
    model = tmp_path / "model.gguf"
    model.write_bytes(b"not a model")
    base = load_config(REPO / "configs" / "efficient.json")

    def make(**overrides):
        budgets = overrides.pop("budgets", None)
        config = replace(base, model_path=model, detector_dir=artifacts / "detector", knowledge_path=knowledge_file)
        if budgets:
            config = replace(config, budgets=replace(config.budgets, **budgets))
        return replace(config, **overrides)

    return make


def synthetic_case(artifacts: Path, cls: str, pool: str = "test") -> str:
    """A case of the given class in the synthetic build (test code may read the synthetic labels)."""
    for label in read_jsonl(artifacts / "evaluator" / "labels.jsonl"):
        if label["true_class"] == cls and label["pool"] == pool:
            return label["case_id"]
    raise LookupError(f"no synthetic {cls} case in pool {pool}")


@pytest.fixture(scope="session")
def store(artifacts):
    from agent.store import DetectorStore
    return DetectorStore(artifacts / "detector")


@pytest.fixture
def toolbox(make_config):
    from agent.tools import Toolbox
    return Toolbox.from_config(make_config())


@pytest.fixture
def tiny_index():
    from agent.knowledge import BM25Index
    return BM25Index(TINY_PASSAGES)
