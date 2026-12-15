import json
import sqlite3

import pytest

from evaluation.export_flows import export_pool, main
from system.flowdb import read_meta
from tests.system.conftest import FLOWS, OTHER_POOL, cases_file  # noqa: F401  (fixture)

CLASS_NAMES = ("benign", "port_scan", "syn_flood", "ftp_bruteforce")


@pytest.fixture
def labels_file(tmp_path):
    rows = [{"case_id": c["case_id"], "true_class": CLASS_NAMES[i % 4], "pool": "dev"} for i, c in enumerate(FLOWS)]
    rows += [{"case_id": c["case_id"], "true_class": "syn_flood", "pool": "test"} for c in OTHER_POOL]
    path = tmp_path / "labels.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return path


def _ids(path):
    con = sqlite3.connect(path)
    try:
        return [r[0] for r in con.execute("SELECT flow_id FROM flows ORDER BY flow_id")]
    finally:
        con.close()


def test_only_the_chosen_pool_goes_into_the_database(tmp_path, cases_file, labels_file):
    out = tmp_path / "system_db" / "flows.sqlite"
    n = export_pool("dev", cases_file, labels_file, out)
    assert n == len(FLOWS) and _ids(out) == sorted(c["case_id"] for c in FLOWS)
    assert read_meta(out)["pool"] == "dev"
    export_pool("test", cases_file, labels_file, out)
    assert _ids(out) == [OTHER_POOL[0]["case_id"]] and read_meta(out)["pool"] == "test"


def test_no_label_reaches_the_database(tmp_path, cases_file, labels_file):
    out = tmp_path / "flows.sqlite"
    export_pool("dev", cases_file, labels_file, out)
    con = sqlite3.connect(out)
    dump = "\n".join(con.iterdump())
    con.close()
    assert "true_class" not in dump and not any(name in dump for name in CLASS_NAMES)


def test_unknown_pool_is_refused(tmp_path, cases_file, labels_file):
    with pytest.raises(ValueError, match="pool"):
        export_pool("train", cases_file, labels_file, tmp_path / "x.sqlite")


def test_command_line(tmp_path, cases_file, labels_file, capsys):
    out = tmp_path / "flows.sqlite"
    main(["--pool", "dev", "--cases", str(cases_file), "--labels", str(labels_file), "--out", str(out)])
    assert _ids(out) == sorted(c["case_id"] for c in FLOWS)
    assert f"{len(FLOWS)} dev flows" in capsys.readouterr().out


def test_sample_takes_a_fixed_random_subset_of_the_pool(tmp_path, cases_file, labels_file):
    out = tmp_path / "flows.sqlite"
    assert export_pool("dev", cases_file, labels_file, out, sample=3) == 3
    first = _ids(out)
    assert len(first) == 3 and set(first) <= {c["case_id"] for c in FLOWS}
    assert read_meta(out)["sample"] == "3"
    export_pool("dev", cases_file, labels_file, out, sample=3)
    assert _ids(out) == first  # same seed, same flows


def test_sample_larger_than_the_pool_is_refused(tmp_path, cases_file, labels_file):
    with pytest.raises(ValueError, match="sample"):
        export_pool("dev", cases_file, labels_file, tmp_path / "x.sqlite", sample=len(FLOWS) + 1)


def test_command_line_sample(tmp_path, cases_file, labels_file, capsys):
    out = tmp_path / "flows.sqlite"
    main(["--pool", "dev", "--sample", "2", "--cases", str(cases_file), "--labels", str(labels_file),
          "--out", str(out)])
    assert len(_ids(out)) == 2 and "2 dev flows" in capsys.readouterr().out
