import json

from system.investigate import main
from tests.system.test_agent import FakeModel, answer, query
from tests.system.test_chat import config_file  # noqa: F401 (a fixture)


def test_investigate_answers_one_question_with_a_fixed_category_and_case(config_file, capsys, tmp_path):  # noqa: F811
    fake = FakeModel([query("flow_id = 'case-000104'"), answer("Rejected (EV-0002).")])
    assert main(["Is this flow unusual?", "--category", "flow_query", "--case", "case-000104",
                 "--config", str(config_file)], model=fake) == 0
    out = capsys.readouterr().out
    assert "agent> Rejected (EV-0002)." in out and "**Case:** case-000104" in out
    (folder,) = (tmp_path / "inv").iterdir()
    summary = json.loads((folder / "investigation.json").read_text())
    assert summary["request"] == {"category": "flow_query", "case_id": "case-000104"}
    assert summary["status"] == "completed" and summary["investigation_id"] == folder.name
    assert sorted(p.name for p in folder.iterdir()) == ["investigation.json", "report.md", "response.json",
                                                        "trace.json", "validation.json"]
