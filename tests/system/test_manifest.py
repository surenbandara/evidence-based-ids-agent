import hashlib
import json

from system.manifest import cached_sha256, git_state
from tests.system.conftest import REPO


def test_a_files_hash_is_cached_until_the_file_changes(tmp_path):
    model, cache = tmp_path / "m.gguf", tmp_path / "cache" / "sha256.json"
    model.write_bytes(b"abc")
    assert cached_sha256(model, cache) == hashlib.sha256(b"abc").hexdigest()
    assert list(json.loads(cache.read_text()).values())[0]["sha256"] == hashlib.sha256(b"abc").hexdigest()
    model.write_bytes(b"abcd")
    assert cached_sha256(model, cache) == hashlib.sha256(b"abcd").hexdigest()


def test_a_missing_file_has_no_hash(tmp_path):
    assert cached_sha256(tmp_path / "none.gguf", tmp_path / "c.json") is None


def test_git_state_names_the_commit_and_whether_files_changed():
    state = git_state(REPO)
    assert len(state["commit"]) == 40 and isinstance(state["dirty"], bool)
