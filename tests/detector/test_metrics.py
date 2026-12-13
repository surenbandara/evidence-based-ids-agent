import json

import pytest

from detector.metrics import evaluate, metrics_markdown, plot_confusion

Y_TRUE = ["benign", "benign", "syn_flood", "port_scan", "ftp_bruteforce", "ftp_bruteforce"]
Y_PRED = ["benign", "syn_flood", "syn_flood", "syn_flood", "ftp_bruteforce", "benign"]


def test_evaluate_worked_example():
    m = evaluate(Y_TRUE, Y_PRED)
    assert m["accuracy"] == pytest.approx(0.5)
    assert m["macro"]["precision"] == pytest.approx(0.458333, abs=1e-6)
    assert m["macro"]["recall"] == pytest.approx(0.5)
    assert m["macro"]["f1"] == pytest.approx(0.416667, abs=1e-6)
    assert m["per_class"]["syn_flood"]["f1"] == pytest.approx(0.5)
    assert m["per_class"]["port_scan"]["f1"] == 0.0
    assert m["per_class"]["ftp_bruteforce"]["f1"] == pytest.approx(2 / 3)
    assert m["per_class"]["benign"]["support"] == 2
    assert m["confusion_matrix"]["labels"] == ["benign", "syn_flood", "port_scan", "ftp_bruteforce"]
    assert m["confusion_matrix"]["counts"] == [[1, 1, 0, 0], [0, 1, 0, 0], [0, 1, 0, 0], [1, 0, 0, 1]]
    assert m["confusion_matrix"]["row_normalised"][3] == [0.5, 0.0, 0.0, 0.5]
    assert m["benign_fpr"] == pytest.approx(0.5)
    json.dumps(m)


def test_markdown_and_plot(tmp_path):
    m = evaluate(Y_TRUE, Y_PRED)
    md = metrics_markdown({"random_forest/test": m})
    assert "random_forest/test" in md and "macro F1" in md
    plot_confusion(m, "RF test", tmp_path / "cm.png")
    assert (tmp_path / "cm.png").stat().st_size > 0
