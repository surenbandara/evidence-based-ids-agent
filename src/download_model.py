"""Download one LLM (GGUF) listed in models.json into models/<name>/, unless it is already there.

    python src/download_model.py [name]      (default qwen3-1.7b)
    python src/download_model.py --list
"""
import argparse
import fnmatch
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODELS = json.loads((ROOT / "models.json").read_text())
DEFAULT = "qwen3-1.7b"


def hf_download(repo: str, pattern: str, folder: Path) -> Path:
    from huggingface_hub import HfApi, hf_hub_download
    matches = [f for f in HfApi().list_repo_files(repo) if fnmatch.fnmatch(Path(f).name.lower(), pattern.lower())]
    if len(matches) != 1:
        raise RuntimeError(f"Expected one GGUF match for {pattern} in {repo}; found {matches}. "
                           "Update models.json with an exact filename.")
    print(f"Downloading {repo}/{matches[0]}")
    return Path(hf_hub_download(repo_id=repo, filename=matches[0], local_dir=folder))


def resolve_model(name: str, config: dict, models_dir: Path, download=hf_download) -> Path:
    folder = Path(models_dir) / name
    folder.mkdir(parents=True, exist_ok=True)
    existing = [p for p in folder.rglob("*.gguf")
                if fnmatch.fnmatch(p.name.lower(), config["pattern"].lower()) and p.stat().st_size > 0]
    if len(existing) > 1:
        raise RuntimeError(f"Multiple matching GGUF files in {folder}; keep only the one you want.")
    if existing:
        print(f"Model already present: {existing[0]}")
        return existing[0]
    return download(config["repo"], config["pattern"], folder)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Download a GGUF model listed in models.json.")
    p.add_argument("name", nargs="?", default=DEFAULT, choices=list(MODELS))
    p.add_argument("--list", action="store_true")
    a = p.parse_args(argv)
    if a.list:
        print("\n".join(MODELS))
        return 0
    print(resolve_model(a.name, MODELS[a.name], ROOT / "models"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
