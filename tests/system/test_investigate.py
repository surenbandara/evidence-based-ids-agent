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


def test_the_no_knowledge_diagnostic_empties_the_knowledge_search_and_is_labelled(config_file, capsys,  # noqa: F811
                                                                                   tmp_path):
    """Part 4.1's evidence-removal run: the knowledge tool runs but returns no passages, and every output says so."""
    from tests.system.test_agent import knowledge
    fake = FakeModel([knowledge(["SYN flood"]), answer("Nothing was retrieved.")])
    assert main(["How does a SYN flood work?", "--category", "security_knowledge", "--diagnostic", "no-knowledge",
                 "--config", str(config_file)], model=fake) == 0
    out = capsys.readouterr().out
    assert "DIAGNOSTIC RUN: evidence removal: retrieve_knowledge returns no passages" in out
    (folder,) = (tmp_path / "inv").iterdir()
    summary = json.loads((folder / "investigation.json").read_text())
    assert summary["diagnostic"] == "evidence removal: retrieve_knowledge returns no passages"
    trace = json.loads((folder / "trace.json").read_text())
    (call,) = [r for r in trace if r.get("name") == "retrieve_knowledge"]
    assert call["status"] == "ok" and call["result"] == []
    report = (folder / "report.md").read_text()
    assert report.splitlines()[2] == ("**Diagnostic run:** evidence removal: retrieve_knowledge returns no passages. "
                                      "Not a standard investigation.")


def test_a_standard_investigation_is_not_labelled_diagnostic(config_file, tmp_path):  # noqa: F811
    fake = FakeModel([query("flow_id = 'case-000104'"), answer("Rejected (EV-0002).")])
    main(["Is this flow unusual?", "--category", "flow_query", "--config", str(config_file)], model=fake)
    (folder,) = (tmp_path / "inv").iterdir()
    assert json.loads((folder / "investigation.json").read_text())["diagnostic"] is None
    assert "Diagnostic run" not in (folder / "report.md").read_text()
