"""Shared agent test helpers: a synthetic detector build, a tiny knowledge corpus and config factories."""
import json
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


class ScriptedModel:
    """A stand-in for the LLM: returns prepared outputs in order (or raises them) and records every call."""

    def __init__(self, outputs: list) -> None:
        self.outputs = list(outputs)
        self.calls: list[dict] = []
        self.resets = 0

    def reset(self) -> None:
        self.resets += 1

    def complete(self, messages, *, max_tokens, schema=None, deadline=None):
        from agent.llm import Completion, split_thinking
        self.calls.append({"messages": [dict(m) for m in messages], "max_tokens": max_tokens, "schema": schema,
                           "deadline": deadline})
        assert self.outputs, "ScriptedModel ran out of outputs"
        out = self.outputs.pop(0)
        if isinstance(out, Exception):
            raise out
        thinking, content = split_thinking(out)
        return Completion(content=content, thinking=thinking, raw=out,
                          prompt_tokens=sum(len(str(m["content"]).split()) for m in messages),
                          completion_tokens=len(out.split()), seconds=0.0, finish_reason="stop")


def action(name: str, **args) -> str:
    return json.dumps({"thought": f"call {name}", "action": name, "args": args})


_JUSTIFICATION_KEYS = ("observed_behaviour", "model_evidence", "security_interpretation", "uncertainty")


def assessment(**overrides) -> str:
    """A valid assessment for the happy path (E1 run_detector, E2 inspect_traffic, E3 search_knowledge)."""
    a = {"decision": "syn_flood", "certainty": "high",
         "certainty_reason": "The detector and the observed behaviour agree.",
         "justification": {
             "observed_behaviour": [{"claim": "The connection attempt was rejected by the server.",
                                     "evidence_ids": ["E2"]}],
             "model_evidence": {"explained_class": None, "output_scale": "probability",
                                "claims": [{"claim": "The detector predicted syn_flood.", "evidence_ids": ["E1"]}]},
             "security_interpretation": [{"claim": "Half-open SYN connections match a SYN flood.",
                                          "passage_ids": ["TINY-SYN-01"], "evidence_ids": ["E3"]}],
             "uncertainty": [{"claim": "The flow is a single connection.", "evidence_ids": ["E2"]}]}}
    for key, value in overrides.items():
        if key in _JUSTIFICATION_KEYS:
            a["justification"][key] = value
        else:
            a[key] = value
    return json.dumps(a)
