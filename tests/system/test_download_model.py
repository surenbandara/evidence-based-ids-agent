import pytest

from download_model import MODELS, main, resolve_model

CONFIG = {"repo": "Example/Model-GGUF", "pattern": "*Q8_0.gguf"}


def test_a_local_file_is_used_without_downloading(tmp_path):
    folder = tmp_path / "m"
    folder.mkdir()
    (folder / "Model-Q8_0.gguf").write_bytes(b"gguf")
    assert resolve_model("m", CONFIG, tmp_path, download=None) == folder / "Model-Q8_0.gguf"


def test_two_matching_local_files_are_refused(tmp_path):
    folder = tmp_path / "m"
    folder.mkdir()
    for name in ("a-Q8_0.gguf", "b-Q8_0.gguf"):
        (folder / name).write_bytes(b"gguf")
    with pytest.raises(RuntimeError, match="Multiple"):
        resolve_model("m", CONFIG, tmp_path, download=None)


def test_a_missing_file_is_downloaded_into_the_model_folder(tmp_path):
    calls = []

    def fake_download(repo, pattern, folder):
        calls.append((repo, pattern, folder))
        path = folder / "Model-Q8_0.gguf"
        path.write_bytes(b"gguf")
        return path

    path = resolve_model("m", CONFIG, tmp_path, download=fake_download)
    assert calls == [("Example/Model-GGUF", "*Q8_0.gguf", tmp_path / "m")] and path.exists()


def test_unknown_model_name_is_refused(capsys):
    with pytest.raises(SystemExit):
        main(["no-such-model"])
    assert "qwen3-1.7b" in MODELS
