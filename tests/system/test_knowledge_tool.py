import json

import pytest

from system.config import ROOT
from system.knowledge_tool import TOP_K, KnowledgeBase, KnowledgeError, tokenize
from tests.system.conftest import TINY_PASSAGES

REAL_PASSAGES = ROOT / "knowledge" / "passages.jsonl"


def _ids(results):
    return [r["passage_id"] for r in results]


def test_tokenize_splits_on_anything_but_letters_and_digits():
    assert tokenize("SYN-ACK, T1499.001!") == ["syn", "ack", "t1499", "001"]


def test_keywords_bring_the_best_matching_passage_first_with_its_source(knowledge_file):
    out = KnowledgeBase(knowledge_file).search(["SYN flood", "half-open"])
    assert out[0]["passage_id"] == "TINY-SYN-01"
    assert list(out[0]) == ["passage_id", "document_id", "title", "organisation", "url", "text", "score"]
    assert (out[0]["title"], out[0]["url"]) == ("SYN flooding", "https://example.org/syn")
    assert out[0]["text"] == TINY_PASSAGES[0]["text"]


def test_at_most_three_passages_come_back_best_first(knowledge_file):
    out = KnowledgeBase(knowledge_file).search(["connection", "ports", "passwords", "SYN", "REJ", "prevents"])
    assert TOP_K == 3 and len(out) == 3
    scores = [r["score"] for r in out]
    assert scores == sorted(scores, reverse=True) and all(s > 0 for s in scores)


def test_keywords_that_match_nothing_return_an_empty_list(knowledge_file):
    assert KnowledgeBase(knowledge_file).search(["zzzz", "qqqq"]) == []


def test_equal_scores_are_ordered_by_passage_id(tmp_path):
    same = [dict(p, text="alpha beta gamma delta") for p in TINY_PASSAGES]
    path = tmp_path / "p.jsonl"
    path.write_text("".join(json.dumps(p) + "\n" for p in same))
    assert _ids(KnowledgeBase(path).search(["alpha"])) == sorted(p["passage_id"] for p in TINY_PASSAGES)[:3]


@pytest.mark.parametrize("keywords", ["SYN flood", [], [""], ["   "], [5], None, ["a"] * 9, ["a" * 61]])
def test_bad_keywords_are_refused_with_a_reason(knowledge_file, keywords):
    with pytest.raises(KnowledgeError, match="keywords"):
        KnowledgeBase(knowledge_file).search(keywords)


def test_a_passage_without_its_source_or_a_repeated_id_is_refused(tmp_path):
    path = tmp_path / "p.jsonl"
    path.write_text("".join(json.dumps(p) + "\n" for p in TINY_PASSAGES + TINY_PASSAGES[:1]))
    with pytest.raises(ValueError, match="duplicate"):
        KnowledgeBase(path)
    broken = {**TINY_PASSAGES[0], "source": {"title": "no url"}}
    path.write_text(json.dumps(broken) + "\n")
    with pytest.raises(ValueError, match="source is missing"):
        KnowledgeBase(path)


@pytest.mark.skipif(not REAL_PASSAGES.is_file(), reason="needs knowledge/passages.jsonl")
@pytest.mark.parametrize("keywords, expected", [
    (["SYN flood", "mitigation", "SYN cookies"], {"RFC4987-04", "MITRE-T1499.001-02"}),
    (["port scan", "network service discovery", "prevent"], {"MITRE-T1046-01", "MITRE-T1046-02"}),
    (["FTP", "password guessing", "account lockout"], {"MITRE-T1110.001-01", "MITRE-T1110.001-03"}),
])
def test_the_real_collection_finds_how_each_attack_works_and_how_to_stop_it(keywords, expected):
    found = set(_ids(KnowledgeBase(REAL_PASSAGES).search(keywords)))
    assert found & expected, found


def test_each_passage_names_its_source_document_from_sources_json():
    from system.config import ROOT
    kb = KnowledgeBase(ROOT / "knowledge" / "passages.jsonl")
    by_id = {p["passage_id"]: p for p in kb.search(["SYN", "flood", "port", "scan", "nmap", "FTP"])}
    assert all(p["document_id"] for p in by_id.values())
    nmap = KnowledgeBase(ROOT / "knowledge" / "passages.jsonl").search(["TCP connect scan", "SYN scan", "nmap"])
    assert {p["document_id"] for p in nmap} <= {"NMAP-TECH", "NMAP-BASICS"}


def test_without_sources_json_the_document_is_unknown_not_guessed(knowledge_file):
    assert all(p["document_id"] is None for p in KnowledgeBase(knowledge_file).search(["SYN flood"]))
