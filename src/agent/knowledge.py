"""The local security-knowledge corpus and BM25 retrieval over it (spec 6.4). No embeddings, no network."""
import math
import re
from collections import Counter
from pathlib import Path

from detector.io import read_jsonl

_TOKEN = re.compile(r"[a-z0-9]+")
SOURCE_FIELDS = ("title", "organisation", "url", "retrieved", "licence")


def tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


def load_passages(path: Path) -> list[dict]:
    passages = read_jsonl(Path(path))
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


class BM25Index:
    """Okapi BM25 over each passage's text and source title."""

    def __init__(self, passages: list[dict], k1: float = 1.5, b: float = 0.75) -> None:
        self.passages = list(passages)
        self.k1, self.b = k1, b
        self.docs = [Counter(tokenize(p["text"] + " " + p["source"]["title"])) for p in self.passages]
        self.lengths = [sum(d.values()) for d in self.docs]
        self.avgdl = sum(self.lengths) / len(self.lengths) if self.lengths else 0.0
        df = Counter(t for d in self.docs for t in d)
        n = len(self.docs)
        self.idf = {t: math.log((n - k + 0.5) / (k + 0.5) + 1.0) for t, k in df.items()}

    def search(self, query: str, top_k: int) -> list[tuple[dict, float]]:
        terms = list(dict.fromkeys(tokenize(query)))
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
        return scored[:top_k]


def search_knowledge(index: BM25Index, query: str, top_k: int) -> dict:
    return {"query": query, "results": [
        {"passage_id": p["passage_id"],
         "source": {k: p["source"][k] for k in ("title", "organisation", "url")},
         "text": p["text"], "score": float(s)} for p, s in index.search(query, top_k)]}
