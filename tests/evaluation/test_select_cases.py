"""The evaluation-case selection, on made-up flows: no real label or test-pool flow is read here."""
import json

import pytest

from evaluation.select_cases import REQUEST, SLOTS, main, select_cases

CLASSES = ("benign", "syn_flood", "port_scan", "ftp_bruteforce")


def _row(n, true_class, pool="test", predicted=None, top=0.9, conn_state="SF", src_bytes=100.0, dst_bytes=100.0):
    """One made-up case: its label, its stored prediction and its observed values."""
    case_id = f"case-{n:06d}"
    predicted = predicted or true_class
    rest = (1.0 - top) / 3
    scores = {c: (top if c == predicted else rest) for c in CLASSES}
    return ({"case_id": case_id, "true_class": true_class, "pool": pool},
            {"case_id": case_id, "predicted_class": predicted, "class_scores": scores},
            {"case_id": case_id, "observed": {"conn_state": conn_state, "src_bytes": src_bytes,
                                              "dst_bytes": dst_bytes}})


def _store(extra=()):
    rows, n = [], 0
    for c in CLASSES:
        for _ in range(12):
            n += 1
            rows.append(_row(n, c))
    for kw in extra:
        n += 1
        rows.append(_row(n, **kw))
    for _ in range(5):
        n += 1
        rows.append(_row(n, "ftp_bruteforce", pool="hard_case_ftp_6969", predicted="port_scan",
                         conn_state="REJ", src_bytes=0.0, dst_bytes=0.0))
    labels, preds, cases = (list(x) for x in zip(*rows))
    return labels, {p["case_id"]: p for p in preds}, {c["case_id"]: c for c in cases}


def _by_slot(chosen):
    return {c["slot"]: c for c in chosen}


def test_twenty_slots_eight_benign_four_per_attack_class_and_the_hard_case_from_its_own_pool():
    chosen = select_cases(*_store(), seed=42)
    assert [c["slot"] for c in chosen] == list(range(1, 21)) and len(SLOTS) == 20
    assert len({c["case_id"] for c in chosen}) == 20
    counts = {k: sum(c["true_class"] == k for c in chosen) for k in CLASSES}
    assert counts == {"benign": 8, "syn_flood": 4, "port_scan": 4, "ftp_bruteforce": 4}
    assert all(c["pool"] == "test" for c in chosen[:19]) and chosen[19]["pool"] == "hard_case_ftp_6969"


def test_a_hard_slot_takes_a_misclassified_case_first_then_the_smallest_score_gap():
    chosen = _by_slot(select_cases(*_store([
        {"true_class": "syn_flood", "predicted": "port_scan", "top": 0.6},    # misclassified
        {"true_class": "port_scan", "top": 0.4},                              # correct, but unsure
    ]), seed=42))
    assert chosen[12]["predicted_class"] == "port_scan" and chosen[12]["rule"] == "misclassified"
    assert chosen[16]["margin"] == pytest.approx(0.4 - 0.2) and chosen[16]["rule"] == "smallest score gap"


def test_attack_like_benign_slots_take_rejected_unanswered_or_empty_flows_or_say_they_fell_back():
    chosen = _by_slot(select_cases(*_store([{"true_class": "benign", "conn_state": "REJ"}]), seed=42))
    assert chosen[6]["rule"] == "attack-like: REJ, S0, reset in the handshake, half-open or no payload"
    assert chosen[7]["rule"].startswith("typical (fallback:")  # only one such benign flow exists


def test_the_same_seed_picks_the_same_cases():
    store = _store()
    assert select_cases(*store, seed=7) == select_cases(*store, seed=7)
    assert select_cases(*store, seed=7) != select_cases(*store, seed=8)


def test_the_questions_are_label_free_shuffled_and_the_selection_stays_with_the_evaluator(tmp_path, capsys):
    labels, preds, cases = _store()
    paths = {name: tmp_path / f"{name}.jsonl" for name in ("labels", "predictions", "cases")}
    for name, rows in (("labels", labels), ("predictions", preds.values()), ("cases", cases.values())):
        paths[name].write_text("".join(json.dumps(r) + "\n" for r in rows))
    selection, questions = tmp_path / "evaluator" / "evaluation_cases.json", tmp_path / "questions.jsonl"
    assert main(["--labels", str(paths["labels"]), "--predictions", str(paths["predictions"]),
                 "--cases", str(paths["cases"]), "--out", str(selection), "--questions", str(questions)]) == 0
    kept = json.loads(selection.read_text())
    runs = [json.loads(line) for line in questions.read_text().splitlines()]
    assert all(set(r) == {"run", "case_id", "question"} for r in runs[:20])  # no class, slot or pool
    assert runs[0]["question"] == REQUEST.format(case_id=runs[0]["case_id"])
    by_slot = [s["case_id"] for s in kept["slots"]]
    assert sorted(r["case_id"] for r in runs[:20]) == sorted(by_slot) and [r["case_id"] for r in runs[:20]] != by_slot
    assert runs[20]["diagnostic"] and runs[20]["case_id"] == kept["slots"][12]["case_id"]  # slot 13, rerun
    printed = capsys.readouterr().out
    assert "case-" not in printed and not any(c in printed for c in CLASSES)  # safe to run in front of anyone
