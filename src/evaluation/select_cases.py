"""Choose the fixed set of 20 held-out evaluation cases (Part 4.1), and write the questions the agent is asked.

    python -m evaluation.select_cases [--seed 42]

The plan is in docs/final-report/evaluation-cases.md: 8 benign and 4 of each attack class from the test pool, six of
them difficult, and one port-6969 hard case. The true classes and detector scores are read only here, to choose the
cases. Two files come out:
- the selection, with each case's slot, true class and reason for choosing it: artifacts/evaluator/ (evaluator only);
- the questions, with only a run number, the case ID and the request, in a seeded random order that says nothing
  about the class: artifacts/evaluation/questions.jsonl. This is all the agent ever receives.
Nothing printed names a case or a class, so the script can be run in front of anyone.
"""
import argparse
import json
import random
from pathlib import Path

REQUEST = ("Investigate flow {case_id}. Is it benign or an attack? Justify your decision with evidence and "
           "recommend a response.")
TEST, HARD_POOL = "test", "hard_case_ftp_6969"
# conn_state values that attacks in this data produce and most benign flows do not
ATTACK_LIKE_STATES = ("REJ", "S0", "RSTOS0", "RSTRH", "SH", "SHR")
ATTACK_LIKE = "attack-like: REJ, S0, reset in the handshake, half-open or no payload"

# (slot, true class, kind). Kinds: typical = seeded random; attack_like = benign that looks like an attack;
# hard = misclassified by the detector, else the smallest gap between its top two scores; hard_pool = the
# port-6969 pool, whose label (ftp_bruteforce) and behaviour (one refused SYN) disagree.
SLOTS = ([(n, "benign", "typical") for n in range(1, 6)] + [(6, "benign", "attack_like"), (7, "benign", "attack_like"),
         (8, "benign", "hard")]
         + [(n, "syn_flood", "typical") for n in (9, 10, 11)] + [(12, "syn_flood", "hard")]
         + [(n, "port_scan", "typical") for n in (13, 14, 15)] + [(16, "port_scan", "hard")]
         + [(17, "ftp_bruteforce", "typical"), (18, "ftp_bruteforce", "typical"), (19, "ftp_bruteforce", "hard"),
            (20, "ftp_bruteforce", "hard_pool")])
_ORDER = {"hard": 0, "attack_like": 1, "hard_pool": 2, "typical": 3}  # hard cases first, so random picks miss them
DIAGNOSTIC_SLOT = 13  # rerun as the evidence-removal diagnostic, reported apart from the 20


def _margin(scores: dict) -> tuple[float, str]:
    """The gap between the top two class scores, and the runner-up class."""
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    return ranked[0][1] - ranked[1][1], ranked[1][0]


def _attack_like(observed: dict) -> bool:
    return (observed.get("conn_state") in ATTACK_LIKE_STATES
            or (observed.get("src_bytes") == 0 and observed.get("dst_bytes") == 0))


def select_cases(labels: list[dict], predictions: dict, cases: dict, seed: int) -> list[dict]:
    """The 20 cases in slot order, each with why it was chosen."""
    rng = random.Random(seed)
    taken: set[str] = set()
    chosen = {}
    for slot, cls, kind in sorted(SLOTS, key=lambda s: (_ORDER[s[2]], s[0])):
        pool = HARD_POOL if kind == "hard_pool" else TEST
        pool_rows = sorted((r for r in labels if r["pool"] == pool and r["true_class"] == cls
                            and r["case_id"] not in taken), key=lambda r: r["case_id"])
        ids = [r["case_id"] for r in pool_rows]
        pick, rule = None, None
        if kind == "hard":
            wrong = [i for i in ids if predictions[i]["predicted_class"] != cls]
            if wrong:
                pick, rule = rng.choice(wrong), "misclassified"
            elif ids:
                pick, rule = min(ids, key=lambda i: (_margin(predictions[i]["class_scores"])[0], i)), "smallest score gap"
        elif kind == "attack_like":
            like = [i for i in ids if _attack_like(cases[i]["observed"])]
            if like:
                pick, rule = rng.choice(like), ATTACK_LIKE
            elif ids:
                pick, rule = rng.choice(ids), "typical (fallback: no attack-like benign flow left)"
        elif ids:
            pick, rule = rng.choice(ids), ("port-6969 hard case" if kind == "hard_pool" else "typical")
        if pick is None:
            raise ValueError(f"slot {slot}: no {cls} case left in the {pool} pool")
        taken.add(pick)
        margin, runner_up = _margin(predictions[pick]["class_scores"])
        chosen[slot] = {"slot": slot, "case_id": pick, "true_class": cls, "pool": pool, "kind": kind, "rule": rule,
                        "predicted_class": predictions[pick]["predicted_class"], "margin": round(margin, 4),
                        "runner_up": runner_up}
    return [chosen[s] for s in sorted(chosen)]


def questions(chosen: list[dict], seed: int) -> list[dict]:
    """The agent's runs, shuffled so their order says nothing about the class; the diagnostic rerun comes last."""
    ids = [c["case_id"] for c in chosen]
    random.Random(seed + 1).shuffle(ids)
    runs = [{"run": k, "case_id": i, "question": REQUEST.format(case_id=i)} for k, i in enumerate(ids, start=1)]
    diag = next(c["case_id"] for c in chosen if c["slot"] == DIAGNOSTIC_SLOT)
    runs.append({"run": len(runs) + 1, "case_id": diag, "question": REQUEST.format(case_id=diag),
                 "diagnostic": "evidence removal: retrieve_knowledge returns no passages; reported separately"})
    return runs


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Choose the 20 held-out evaluation cases and write their questions.")
    p.add_argument("--labels", type=Path, default=Path("artifacts/evaluator/labels.jsonl"))
    p.add_argument("--predictions", type=Path, default=Path("artifacts/detector/predictions.jsonl"))
    p.add_argument("--cases", type=Path, default=Path("artifacts/detector/cases.jsonl"))
    p.add_argument("--out", type=Path, default=Path("artifacts/evaluator/evaluation_cases.json"))
    p.add_argument("--questions", type=Path, default=Path("artifacts/evaluation/questions.jsonl"))
    p.add_argument("--seed", type=int, default=42)
    a = p.parse_args(argv)
    labels = _jsonl(a.labels)
    wanted = {r["case_id"] for r in labels if r["pool"] in (TEST, HARD_POOL)}
    predictions = {r["case_id"]: r for r in _jsonl(a.predictions) if r["case_id"] in wanted}
    cases = {r["case_id"]: r for r in _jsonl(a.cases) if r["case_id"] in wanted}
    chosen = select_cases(labels, predictions, cases, a.seed)
    runs = questions(chosen, a.seed)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps({"seed": a.seed, "request": REQUEST, "slots": chosen,
                                 "diagnostic_slot": DIAGNOSTIC_SLOT}, indent=2) + "\n")
    a.questions.parent.mkdir(parents=True, exist_ok=True)
    a.questions.write_text("".join(json.dumps(r) + "\n" for r in runs))
    fallbacks = sum(c["rule"].startswith("typical (fallback") for c in chosen)
    print(f"{len(chosen)} cases chosen ({fallbacks} slot(s) fell back) -> {a.out} (evaluator only)")
    print(f"{len(runs)} questions (the last one is the diagnostic rerun) -> {a.questions}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
