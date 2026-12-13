"""Build knowledge/passages.jsonl as verbatim excerpts of downloaded sources (spec 6.4).

    python -m agent.corpus --sources knowledge/sources.json --raw knowledge/raw [--fetch] [--out knowledge/passages.jsonl]

Downloaded pages are untrusted data: they are only parsed with the standard-library HTML parser, never executed.
"""
import argparse
import hashlib
import json
import urllib.request
from datetime import date
from html.parser import HTMLParser
from pathlib import Path

from detector.io import write_json, write_jsonl

USER_AGENT = "corpus-builder/1.0"
MIN_WORDS, MAX_WORDS = 40, 150
_SKIP = {"script", "style", "nav", "noscript", "head"}
_BLOCK = {"p", "div", "li", "br", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article",
          "table", "ul", "ol", "dt", "dd", "pre", "header", "footer", "blockquote", "hr"}


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skipping = 0

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP:
            self.skipping += 1
        elif tag in _BLOCK:
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in _SKIP:
            self.skipping = max(0, self.skipping - 1)
        elif tag in _BLOCK:
            self.parts.append(" ")

    def handle_data(self, data):
        if not self.skipping:
            self.parts.append(data)


def normalise(text: str) -> str:
    return " ".join(text.split())


def html_to_text(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    parser.close()
    return normalise("".join(parser.parts))


def cut_passage(text: str, start: str, end: str) -> str:
    """From the start of `start` (which must occur exactly once) to the end of the first `end` after it."""
    count = text.count(start)
    if count != 1:
        raise ValueError(f"start marker occurs {count} times: {start[:60]!r}")
    i = text.index(start)
    j = text.find(end, i + len(start))
    if j < 0:
        raise ValueError(f"end marker not found after start: {end[:60]!r}")
    return text[i:j + len(end)].strip()


def _source_text(raw_dir: Path, entry: dict, fmt: str) -> str:
    raw = (raw_dir / entry["file"]).read_text(encoding="utf-8", errors="replace")
    return html_to_text(raw) if fmt == "html" else normalise(raw)


def build_corpus(spec: dict, raw_dir: Path) -> list[dict]:
    raw_dir = Path(raw_dir)
    manifest = json.loads((raw_dir / "manifest.json").read_text())
    texts = {key: _source_text(raw_dir, manifest[key], src["format"]) for key, src in spec["sources"].items()}
    passages, seen = [], set()
    for p in spec["passages"]:
        if p["passage_id"] in seen:
            raise ValueError(f"duplicate passage_id {p['passage_id']}")
        seen.add(p["passage_id"])
        text = cut_passage(texts[p["source"]], p["start"], p["end"])
        words = len(text.split())
        if not MIN_WORDS <= words <= MAX_WORDS:
            raise ValueError(f"{p['passage_id']}: {words} words, outside {MIN_WORDS}-{MAX_WORDS}")
        src, entry = spec["sources"][p["source"]], manifest[p["source"]]
        passages.append({"passage_id": p["passage_id"],
                         "source": {"title": src["title"], "organisation": src["organisation"], "url": src["url"],
                                    "licence": src["licence"], "retrieved": entry["retrieved"],
                                    "sha256": entry["sha256"]},
                         "text": text})
    return passages


def fetch_sources(spec: dict, raw_dir: Path) -> dict:
    raw_dir = Path(raw_dir)
    raw_dir.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for key, src in spec["sources"].items():
        request = urllib.request.Request(src["url"], headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read()
        name = f"{key}.{'html' if src['format'] == 'html' else 'txt'}"
        (raw_dir / name).write_bytes(body)
        manifest[key] = {"retrieved": date.today().isoformat(), "sha256": hashlib.sha256(body).hexdigest(),
                         "file": name}
    write_json(raw_dir / "manifest.json", manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch sources and cut verbatim knowledge passages.")
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--raw", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args(argv)
    spec = json.loads(args.sources.read_text())
    if args.fetch:
        print(f"fetched {len(fetch_sources(spec, args.raw))} sources into {args.raw}")
    if args.out:
        passages = build_corpus(spec, args.raw)
        write_jsonl(args.out, passages)
        print(f"wrote {len(passages)} passages to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
