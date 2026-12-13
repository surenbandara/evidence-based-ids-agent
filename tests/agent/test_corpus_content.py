"""Checks on the committed knowledge corpus (knowledge/passages.jsonl)."""
import json

import pytest

from agent.corpus import build_corpus
from agent.knowledge import BM25Index, load_passages
from tests.agent.conftest import REPO

KNOWLEDGE = REPO / "knowledge"
REQUIRED = ["MITRE-T1499.001", "MITRE-T1046", "MITRE-T1110.001", "MITRE-T1498.001", "MITRE-T1499.002",
            "MITRE-T1595.001", "MITRE-T1110.003", "RFC4987", "RFC959", "RFC9293", "RFC791", "NMAP", "ZEEK"]


def _passages():
    return load_passages(KNOWLEDGE / "passages.jsonl")


def test_corpus_shape():
    ps = _passages()
    assert 30 <= len(ps) <= 40
    assert all(40 <= len(p["text"].split()) <= 150 and "[Page" not in p["text"] for p in ps)
    for key in REQUIRED:
        assert any(p["passage_id"].startswith(key + "-") for p in ps), key
    assert all(p["source"]["retrieved"].startswith("2026-12") and p["source"]["url"].startswith("https://")
               for p in ps)


def test_corpus_is_verbatim_from_raw():
    if not (KNOWLEDGE / "raw" / "manifest.json").exists():
        pytest.skip("knowledge/raw/ not present; run python -m agent.corpus --fetch to check")
    spec = json.loads((KNOWLEDGE / "sources.json").read_text())
    assert build_corpus(spec, KNOWLEDGE / "raw") == _passages()


@pytest.mark.parametrize("query,allowed", [
    ("TCP SYN flood half-open connections exhaust server resources", ("RFC4987", "MITRE-T1499.001")),
    ("scanning many ports to discover listening services", ("MITRE-T1046", "NMAP")),
    ("repeated FTP login attempts guessing passwords", ("MITRE-T1110.001", "RFC959"))])
def test_retrieval_top1(query, allowed):
    top = BM25Index(_passages()).search(query, 1)[0][0]["passage_id"]
    assert top.startswith(allowed)


def test_retrieval_zeek_states_top3():
    top = [p["passage_id"] for p, _ in BM25Index(_passages()).search("Zeek connection state REJ rejected", 3)]
    assert any(t.startswith("ZEEK-") for t in top)
