"""retrieve_knowledge: keyword search over a small local collection of security sources (knowledge/passages.jsonl).

The collection holds short verbatim excerpts from MITRE ATT&CK, IETF RFCs, the Nmap reference guide and the Zeek
documentation, each with a passage ID and its source (knowledge/SOURCES.md lists them). There is no network access at
run time and no embedding model: the model's keywords are joined into one query and the passages are ranked with
Okapi BM25 over their text and source title. The TOP_K best passages with a score above 0 come back, best first.
"""
import json
import math
import re
from collections import Counter
from pathlib import Path

TOOL_NAME = "retrieve_knowledge"
TOP_K = 3
MAX_KEYWORDS = 8
MAX_KEYWORD_CHARS = 60
SOURCE_FIELDS = ("title", "organisation", "url", "retrieved", "licence")
_TOKEN = re.compile(r"[a-z0-9]+")


class KnowledgeError(ValueError):
    """The keywords were refused; the message goes back to the model."""


def tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


def load_passages(path: Path) -> list[dict]:
    passages = [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]
    seen = set()
    for p in passages:
        if not isinstance(p.get("passage_id"), str) or not isinstance(p.get("text"), str):
            raise ValueError(f"passage without passage_id or text: {p}")
        missing = [f for f in SOURCE_FIELDS if not isinstance(p.get("source"), dict) or f not in p["source"]]
        if missing:
            raise ValueError(f"{p['passage_id']}: source is missing {missing}")
        if p["passage_id"] in seen:
            raise ValueError(f"duplicate passage_id {p['passage_id']}")
        seen.add(p["passage_id"])
    return passages


def _documents(sources_path: Path) -> dict[str, str]:
    """Each passage's source document ID (the key in knowledge/sources.json, e.g. RFC4987), as the corpus was cut.
    Without that file the document is unknown: it is never guessed from the passage ID."""
    if not sources_path.is_file():
        return {}
    return {p["passage_id"]: p["source"] for p in json.loads(sources_path.read_text())["passages"]}


class KnowledgeBase:
    """Okapi BM25 (k1 = 1.5, b = 0.75) over each passage's text and source title."""

    def __init__(self, path: Path, k1: float = 1.5, b: float = 0.75) -> None:
        self.passages = load_passages(path)
        self.documents = _documents(Path(path).parent / "sources.json")
        self.k1, self.b = k1, b
        self.docs = [Counter(tokenize(p["text"] + " " + p["source"]["title"])) for p in self.passages]
        self.lengths = [sum(d.values()) for d in self.docs]
        self.avgdl = sum(self.lengths) / len(self.lengths) if self.lengths else 0.0
        df = Counter(t for d in self.docs for t in d)
        n = len(self.docs)
        self.idf = {t: math.log((n - k + 0.5) / (k + 0.5) + 1.0) for t, k in df.items()}

    def search(self, keywords) -> list[dict]:
        if (not isinstance(keywords, list) or not 1 <= len(keywords) <= MAX_KEYWORDS
                or not all(isinstance(k, str) and k.strip() and len(k) <= MAX_KEYWORD_CHARS for k in keywords)):
            raise KnowledgeError(f"keywords must be a list of 1 to {MAX_KEYWORDS} short words or phrases (at most "
                                 f"{MAX_KEYWORD_CHARS} characters each), e.g. [\"SYN flood\", \"mitigation\"]; "
                                 f"got {keywords!r}")
        terms = list(dict.fromkeys(t for k in keywords for t in tokenize(k)))
        scored = []
        for passage, doc, length in zip(self.passages, self.docs, self.lengths):
            score = 0.0
            for t in terms:
                f = doc.get(t, 0)
                if f:
                    score += self.idf[t] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * length / self.avgdl))
            if score > 0:
                scored.append((passage, score))
        scored.sort(key=lambda ps: (-ps[1], ps[0]["passage_id"]))
        return [{"passage_id": p["passage_id"], "document_id": self.documents.get(p["passage_id"]),
                 "title": p["source"]["title"],
                 "organisation": p["source"]["organisation"], "url": p["source"]["url"], "text": p["text"],
                 "score": round(s, 2)} for p, s in scored[:TOP_K]]
