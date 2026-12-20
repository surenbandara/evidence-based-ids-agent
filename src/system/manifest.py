"""What a run used, written as the first line of its trace so the run can be checked and repeated (system.replay):
the settings that change replies, a hash of every input file, the detector's model ID, the git commit, the library
versions and the CPU.
"""
import hashlib
import json
import os
import platform
import subprocess
from importlib import metadata
from pathlib import Path

from system.config import ROOT

# The settings that change what the model replies; replay takes them from the trace.
SETTINGS = ("seed", "n_threads", "n_ctx", "thinking", "sampling", "max_model_calls", "max_tokens", "max_seconds",
            "default_limit", "query_seconds", "reply_format", "guide_first", "compact_at")
LIBRARIES = ("llama_cpp_python", "scikit-learn", "shap", "numpy", "pandas")


def file_sha256(path) -> str | None:
    path = Path(path)
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def cached_sha256(path, cache_path: Path) -> str | None:
    """A large file's hash (the model is about 2 GB), kept in cache_path while the file's size and modification
    time stay the same."""
    path = Path(path)
    if not path.is_file():
        return None
    st = path.stat()
    stamp = {"bytes": st.st_size, "mtime_ns": st.st_mtime_ns}
    cache = json.loads(cache_path.read_text()) if cache_path.is_file() else {}
    entry = cache.get(str(path.resolve()))
    if entry and all(entry.get(k) == v for k, v in stamp.items()):
        return entry["sha256"]
    digest = file_sha256(path)
    cache[str(path.resolve())] = {**stamp, "sha256": digest}
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(cache, indent=2))
    return digest


def git_state(root: Path) -> dict:
    def git(*args):
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                              check=False).stdout.strip()
    return {"commit": git("rev-parse", "HEAD") or None, "dirty": bool(git("status", "--porcelain"))}


def _version(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def _cpu() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def settings_of(cfg) -> dict:
    return {key: getattr(cfg, key) for key in SETTINGS}


def build_manifest(cfg, detector_model_id: str, system_prompt: str) -> dict:
    cache = cfg.trace_dir.parent / ".cache" / "sha256.json"
    files = {
        "prompt": hashlib.sha256(system_prompt.encode("utf-8")).hexdigest(),
        "guides": {p.name: file_sha256(p) for p in sorted(cfg.guides_dir.glob("*.txt"))},
        "flow_db": file_sha256(cfg.db_path),
        "benign_reference": file_sha256(cfg.benign_reference_path),
        "knowledge": file_sha256(cfg.knowledge_path),
        "model": {"file": cfg.model_path.name, "sha256": cached_sha256(cfg.model_path, cache)},
    }
    return {"settings": settings_of(cfg), "files": files, "detector_model_id": detector_model_id,
            "git": git_state(ROOT), "python": platform.python_version(),
            "libraries": {name: _version(name) for name in LIBRARIES},
            "machine": {"cpu": _cpu(), "logical_cpus": os.cpu_count()}}


def changes(recorded: dict, current: dict) -> list[str]:
    """What differs between a recorded run's inputs and today's: with any of these, replies may differ."""
    out = []
    for name in ("prompt", "guides", "flow_db", "benign_reference", "knowledge", "model"):
        if recorded["files"].get(name) != current["files"].get(name):
            out.append(f"{name} changed since that run")
    if recorded.get("detector_model_id") != current.get("detector_model_id"):
        out.append("detector changed since that run")
    if (recorded.get("git") or {}).get("commit") != current["git"]["commit"]:
        out.append(f"code changed since that run (commit {(recorded.get('git') or {}).get('commit')} -> "
                   f"{current['git']['commit']})")
    for name, version in current["libraries"].items():
        if (recorded.get("libraries") or {}).get(name) != version:
            out.append(f"{name} changed since that run")
    return out
