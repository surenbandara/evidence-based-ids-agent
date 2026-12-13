import json

import pytest

from agent.knowledge import BM25Index, load_passages, search_knowledge, tokenize
from agent.tools import ArgumentError, Toolbox
from tests.agent.conftest import TINY_PASSAGES


def test_tokenize():
    assert tokenize("SYN-ACK, T1499.001!") == ["syn", "ack", "t1499", "001"]


def test_search_ranks_and_ties(tiny_index):
    assert tiny_index.search("half-open SYN connections", 3)[0][0]["passage_id"] == "TINY-SYN-01"
    assert tiny_index.search("zzzz qqqq", 3) == [] and tiny_index.search("???", 3) == []
    assert len(tiny_index.search("the", 2)) <= 2
    scores = [s for _, s in tiny_index.search("ports connection", 4)]
    assert scores == sorted(scores, reverse=True) and all(s > 0 for s in scores)


def test_ties_break_by_passage_id():
    same = [dict(p, text="alpha beta gamma delta") for p in TINY_PASSAGES]
    ids = [p["passage_id"] for p, _ in BM25Index(same).search("alpha", 4)]
    assert ids == sorted(ids)


def test_search_knowledge_result_shape(tiny_index):
    r = search_knowledge(tiny_index, "FTP password", 3)
    assert r["query"] == "FTP password" and r["results"][0]["passage_id"] == "TINY-FTP-01"
    first = r["results"][0]
    assert set(first) == {"passage_id", "source", "text", "score"}
    assert set(first["source"]) == {"title", "organisation", "url"}


def test_search_knowledge_tool(make_config):
    tb = Toolbox.from_config(make_config())
    assert "search_knowledge" in tb.names
    cid = tb.store.case_ids[0]
    args = tb.check("search_knowledge", {"query": "FTP password"}, case_id=cid)
    assert args == {"query": "FTP password", "top_k": 3}
    r = tb.run("search_knowledge", args)
    assert r["results"][0]["passage_id"] == "TINY-FTP-01" and r["results"][0]["source"]["url"]
    assert tb.run("search_knowledge", {"query": "zzzz", "top_k": 3})["results"] == []


def test_query_arg_checks(make_config):
    tb = Toolbox.from_config(make_config())
    cid = tb.store.case_ids[0]
    for bad in [{"query": "ab"}, {"query": "x" * 201}, {"query": "syn flood", "top_k": 9}, {"query": 5},
                {"query": "syn flood", "case_id": cid}]:
        with pytest.raises(ArgumentError):
            tb.check("search_knowledge", bad, case_id=cid)


def test_load_passages_rejects_duplicates_and_missing_fields(tmp_path):
    p = tmp_path / "p.jsonl"
    p.write_text("\n".join(json.dumps(x) for x in TINY_PASSAGES + TINY_PASSAGES[:1]))
    with pytest.raises(ValueError, match="duplicate"):
        load_passages(p)
    broken = dict(TINY_PASSAGES[0], source={"title": "t"})
    p.write_text(json.dumps(broken))
    with pytest.raises(ValueError):
        load_passages(p)
    p.write_text("\n".join(json.dumps(x) for x in TINY_PASSAGES))
    assert [x["passage_id"] for x in load_passages(p)] == [x["passage_id"] for x in TINY_PASSAGES]
