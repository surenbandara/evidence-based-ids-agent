# Evaluation cases (Part 4.1)

The assignment asks for "a fixed subset of at least 20 held-out cases covering benign traffic and all selected attack
classes", including "difficult or misclassified examples", with the selection explained and the labels hidden from the
agent. Each case is run as one full investigation, and its decision (benign, attack or insufficient evidence) is scored
against the hidden true class.

## The request

Every case gets the same request, so differences between results come from the case, not from the wording:

> Investigate flow `{case_id}`. Is it benign or an attack? Justify your decision with evidence and recommend a response.

The request names no tools: the agent chooses them. A completed full investigation still needs a successful call to
each required tool (query, inspect, detector, TreeSHAP, knowledge), and validation checks this.

## The 20 cases

| Slot | True class (hidden) | Kind | Selection rule |
|---|---|---|---|
| 1–5 | benign | typical | seeded random |
| 6–7 | benign | looks like an attack | seeded random among benign flows with `conn_state` REJ, S0, RSTOS0, RSTRH, SH or SHR, or with no payload in either direction |
| 8 | benign | difficult | a flow the detector misclassified; if there is none, the smallest gap between the top two detector scores |
| 9–11 | syn_flood | typical | seeded random |
| 12 | syn_flood | difficult | as slot 8 |
| 13–15 | port_scan | typical | seeded random |
| 16 | port_scan | difficult | as slot 8 |
| 17–18 | ftp_bruteforce | typical | seeded random |
| 19 | ftp_bruteforce | difficult | as slot 8 |
| 20 | ftp_bruteforce | label and behaviour disagree | seeded random from the port-6969 hard-case pool |

Slots 1–19 come from the test pool; slot 20 comes from the port-6969 hard-case pool. The selection fills the difficult
slots first, so the random picks cannot take the misclassified flows. Ties on the score gap are broken by case ID.

Why this mix:
- **8 benign, 4 per attack class.** The false-positive rate is computed on benign cases only, so benign gets the
  largest share. Every attack class is covered.
- **Six difficult cases (6–8, 12, 16, 19–20).** They test whether the agent checks the detector against the traffic.
  SYN floods and port scans both produce refused, empty connections, so slots 12 and 16 are the likeliest to be confused.
- **Slot 20.** The 1,018 port-6969 flows were recorded during the FTP brute-force session, but each is one refused SYN
  with no sign of password guessing; they were left out of detector training and metrics for this reason
  (docs/detector-design.md, 7.1). The label says ftp_bruteforce and the traffic says scan-like probe. A careful agent
  should report the conflict, or decide insufficient evidence, rather than claim password guessing. This case is
  reported in its own line as well as in the totals.

## Blinding

- The selection script (`src/evaluation/select_cases.py`) is the only code that reads the true classes. Its output,
  with slots, classes and reasons, goes to `artifacts/evaluator/evaluation_cases.json`, which the system never reads.
- The agent receives only `artifacts/evaluation/questions.jsonl`: run number, case ID and the request, in a seeded
  random order that says nothing about the class.
- The flow database for the final runs (`./generate_dataset.sh eval`) holds the test pool and the hard cases, with no
  labels. Case IDs were assigned after a seeded shuffle, so they reveal nothing either.
- No test-pool flow was looked at while the agent was built; prompts and tools were tuned on the dev pool only.

## The evidence-removal diagnostic

Slot 13 (a typical port scan) is run a second time with `retrieve_knowledge` returning no passages. The check is
whether the agent avoids citing knowledge it did not get, and lowers its conclusion or names the gap in its
limitations. This run is the 21st line of the questions file and is reported separately from the 20. It is started
with `./run.sh investigate --category full_investigation --diagnostic no-knowledge "<question>"`: the knowledge tool still runs and succeeds but
returns no passages, and the run's `investigation.json` and report are labelled as a diagnostic run.

## Running it

```bash
./generate_dataset.sh eval                 # the label-free database: test pool + port-6969 hard cases
PYTHONPATH=src .venv/bin/python -m evaluation.select_cases --seed 42   # prints counts only, no case or class
# then one investigation per line of artifacts/evaluation/questions.jsonl (runs 1-20):
./run.sh investigate --category full_investigation "<question>"
# and the 21st line, the diagnostic:
./run.sh investigate --category full_investigation --diagnostic no-knowledge "<question>"
```

The category is fixed by the harness, not chosen by the model. Every evaluation request is the same kind (investigate
one flow and decide benign or attack), and a probe of the model's first reply showed Qwen3-1.7B does not choose
categories reliably: it gave `flow_query` about 100% probability for every question naming a flow, including
"Is flow case-000002 benign or an attack?". The model still chooses its own tools, their order and arguments.

The selection is deterministic: seed 42 always picks the same 20 cases.

## Scoring

- **Decision.** The agent's decision and suspected class give a predicted class: `benign`, one of the three attack
  classes, or `insufficient_evidence`. An incomplete investigation counts as `insufficient_evidence`.
- **Undecided cases stay in the scores [decided].** Accuracy and macro F1 are computed over all 20 cases, and an
  `insufficient_evidence` case counts as wrong: it is a miss for its true class (lowering that class's recall) and
  adds no false positive to any class. Macro F1 averages the four classes' F1.
- **Also reported.** False-positive rate = benign cases called an attack ÷ benign cases. Abstention rate =
  `insufficient_evidence` ÷ 20. Coverage (decided ÷ 20) and accuracy on decided cases only, beside the headline
  figures, so it is visible how much abstaining cost.
- **Execution evidence.** The share of investigations with every required tool completed, and the share of evidence
  references that resolve (both from `validation.json`).
- **Unsupported-claim rate.** Claims in the audited answers that the cited evidence does not support ÷ all claims in
  those answers. This comes from the manual audit (Part 4.1); no model judges the claims.
- **Manual audit.** At least one benign, one attack and one difficult case (slot 20 among them), checking numbers,
  agreement with the TreeSHAP output, whether cited passages support the claims, and the handling of alternatives
  and uncertainty.

## Limits

- 20 cases give wide uncertainty: 15 of 20 correct has a 95% interval of about 53%–89%.
- Sampling runs at temperature 0.7 with a fixed seed. One run per case shows one possible answer; repeating runs where
  time allows would show the variation.
- The detector's own test errors are few (5 in the whole test split), so the difficult slots fall back to the smallest
  score gap when a class has no misclassified flow.

## The capability questions

The 20 questions written while building the agent (counts, searches, TreeSHAP, knowledge, unanswerable requests) are
a separate capability set, not part of these scores. Questions about `case-000002` refer to a dev-pool flow and need
a test-pool flow ID before any final run. Q19 (time order) and Q20 (attacker identity) cannot be answered from this
data, so they test whether the agent says so.
