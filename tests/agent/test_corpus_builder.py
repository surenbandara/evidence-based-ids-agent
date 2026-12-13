import json

import pytest

from agent.corpus import build_corpus, cut_passage, html_to_text, main, normalise


def test_html_to_text():
    assert html_to_text("<p>A&amp;B <script>x()</script>\n  C</p>") == "A&B C"
    assert html_to_text("<style>p{}</style><nav>menu</nav><div>one</div><div>two</div>") == "one two"
    assert html_to_text("<p>SYN<code>cookies</code></p>") == "SYNcookies"


def test_normalise():
    assert normalise("  a\n\tb\x0c c ") == "a b c"


def test_cut_passage():
    t = "one two three four five"
    assert cut_passage(t, "two", "four") == "two three four"
    for s, e in [("six", "four"), ("two", "one")]:
        with pytest.raises(ValueError):
            cut_passage(t, s, e)
    with pytest.raises(ValueError):
        cut_passage("a b a b", "a", "b")


def _raw(tmp_path, words: int):
    raw = tmp_path / "raw"
    raw.mkdir(exist_ok=True)
    body = " ".join(f"w{i}" for i in range(200))
    (raw / "SRC.txt").write_text("Header\n\n" + body + "\n")
    (raw / "manifest.json").write_text(json.dumps({"SRC": {"retrieved": "2026-12-15", "sha256": "ab", "file": "SRC.txt"}}))
    spec = {"sources": {"SRC": {"title": "T", "organisation": "O", "url": "https://x", "licence": "L", "format": "text"}},
            "passages": [{"passage_id": "SRC-01", "source": "SRC", "start": "w0 ", "end": f" w{words - 1} "}]}
    return spec, raw


def test_build_corpus_word_bounds(tmp_path):
    spec, raw = _raw(tmp_path, 39)
    with pytest.raises(ValueError, match="39 words"):
        build_corpus(spec, raw)
    spec, raw = _raw(tmp_path, 40)
    out = build_corpus(spec, raw)
    assert len(out) == 1 and len(out[0]["text"].split()) == 40
    assert out[0]["source"] == {"title": "T", "organisation": "O", "url": "https://x", "licence": "L",
                                "retrieved": "2026-12-15", "sha256": "ab"}


def test_main_writes_passages(tmp_path):
    spec, raw = _raw(tmp_path, 40)
    (tmp_path / "sources.json").write_text(json.dumps(spec))
    assert main(["--sources", str(tmp_path / "sources.json"), "--raw", str(raw), "--out", str(tmp_path / "p.jsonl")]) == 0
    assert (tmp_path / "p.jsonl").read_text().count("\n") == 1
