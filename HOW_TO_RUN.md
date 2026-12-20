# How to run

Everything runs locally on the CPU. The language model is the open-weight Qwen3-1.7B (Q8_0 GGUF, Apache-2.0) through
llama-cpp-python; no cloud model or service is used by the system.

| Component | Source | Licence |
|---|---|---|
| Language model | Qwen3-1.7B-Q8_0.gguf from <https://huggingface.co/Qwen/Qwen3-1.7B-GGUF> (downloaded by `setup.sh`) | Apache-2.0 |
| Dataset | NetsLab 5G-ORAN IDD, Kaggle `netslabdemo/netslab-5g-oran-idd`, <https://doi.org/10.34740/kaggle/ds/7416931> | CC BY 4.0 |
| Knowledge passages | MITRE ATT&CK, IETF RFCs, Nmap and Zeek documentation: `knowledge/SOURCES.md` | per source, in that file |
| Python packages | `requirements.txt` (ranges), `requirements-lock.txt` (the exact versions used for the reported runs) | per package |

Tested on Ubuntu 22.04 with an Intel Core i7-1355U (6 threads used), 32 GB RAM (the model process peaks at about
3 GB), Python 3.10.12.

## 0. Run everything, in order

Each step says when to run it and what it writes. Steps 1-4 are needed once; steps 5-11 reproduce the reported
evaluation. `sudo` is needed only to read the CPU's energy counter (RAPL); without it energy is estimated.

| # | When | Command | Writes |
|---|---|---|---|
| 1 | Once, first | `./setup.sh` | `.venv/`; the model in `models/` (1.8 GB from Hugging Face); the dataset in `dataset/` (210 MB from Kaggle, needs Kaggle credentials; its SHA-256 is checked) |
| 2 | Once, after 1 | `./train_model.sh` | the detector in `models/detector/`; labels and metrics in `artifacts/evaluator/` |
| 3 | After 2, to check | `./run.sh test` | nothing; about 2 minutes |
| 4 | To try the agent | `./generate_dataset.sh dev` then `./run.sh investigate "Investigate flow case-000002. Is it benign or an attack?"` | `runs/investigations/<ID>/`: report, response.json, validation.json, trace.json |
| 5 | Before the evaluation | `./generate_dataset.sh eval` then `PYTHONPATH=src .venv/bin/python -m evaluation.select_cases --seed 42` | the held-out flow table; `artifacts/evaluation/questions.jsonl` (20 questions + the diagnostic), labels only in `artifacts/evaluator/` |
| 6 | Improved run: 20 cases, one process | section 6, "improved" | 20 investigation folders, one chat session |
| 7 | Baseline run: 3 cases, a process each | section 6, "baseline" | 3 investigation folders |
| 8 | Evidence-removal diagnostic | section 5, question 21 | 1 folder, marked as diagnostic |
| 9 | After all runs: scores (labels are read only here) | section 5 and 6, `evaluation.score` | `artifacts/evaluator/scores-<name>.json` |
| 10 | After 9: audit, faithfulness, figures | section 5, "Audit and figures" | `results/evaluation/audit-sheet.md`, `audit.json`; `artifacts/evaluation/faithfulness-<name>.json`; `docs/final-report/figures/results_*.png` |
| 11 | Last: the report as PDF | `python3 docs/final-report/build_pdf.py` | `docs/final-report/report.pdf` |
| - | Any time: rerun a saved investigation | `./run.sh replay results/evaluation/baseline/session-20261220T165344Z.jsonl` | reruns the sample investigation and reports any difference |

The runs I report are copied from `runs/` (not in git) to `results/evaluation/`: `improved/`, `baseline/`,
`diagnostic/`, `run1/`, `run2/` and `scores/`. The sample incident (baseline case 1) is also in
`docs/final-report/sample/`.

## 1. One-time setup

```bash
sudo apt install python3-venv build-essential cmake    # only if pip has to build llama-cpp-python
./setup.sh              # .venv, the LLM (models.json: Qwen/Qwen3-1.7B-GGUF, Qwen3-1.7B-Q8_0.gguf) and the dataset
./train_model.sh        # preprocessing, the leakage-limited split and the random-forest detector (seed 42)
./generate_dataset.sh dev   # the label-free flow database the agent queries (system_db/flows.sqlite)
./run.sh test           # fast unit tests, about 1-2 minutes
```

- **Dataset:** `setup.sh` downloads NetsLab 5G-ORAN IDD (`netslabdemo/netslab-5g-oran-idd`) from Kaggle and checks
  its SHA-256. It needs Kaggle credentials in `~/.kaggle`.
- **Detector:** `train_model.sh` is deterministic for a given dataset and seed. Its results are in
  `docs/detector-results.md` and `docs/final-report/intrusion-model.md`.
- **Flow database:** `generate_dataset.sh` writes `system_db/flows.sqlite`, which has no labels, pool or IP columns.
  Pools:
  - `dev`: for building and trying the system;
  - `eval`: the held-out test pool plus the port-6969 hard cases, for the final evaluation only;
  - `test`: the test pool alone.
- **Knowledge:** the security sources are `knowledge/passages.jsonl`, 34 verbatim passages from MITRE ATT&CK, IETF
  RFCs, and the Nmap and Zeek documentation. They are listed in `knowledge/SOURCES.md`.

## 2. Ask a question

```bash
./run.sh investigate "Investigate flow case-000002. Is it benign or an attack?"   # one investigation, then exit
./run.sh investigate --category full_investigation "<question>"                  # fix the category
./run.sh chat                                                                    # a loop: one investigation per line
sudo ./run.sh investigate --hw-mon "<question>"   # also hardware graphs; with sudo, CPU energy is measured (RAPL)
```

- **What it prints:** every model reply (its reasoning, plan and action), every tool call with its event ID
  (`EV-NNNN`) and result, the final answer, the validation result and the report.
- **Category:** without `--category`, the model names it in its first reply.
- **Energy:** without `sudo`, RAPL cannot be read, and CPU energy is estimated from CPU load by CodeCarbon.

**What each investigation writes:** a folder `runs/investigations/<investigation ID>/`.

| File | What it holds | What it is for |
|---|---|---|
| `response.json` | The structured answer: case, decision (benign, attack or insufficient_evidence), suspected class, severity, findings with event IDs and source citations, alternatives, limitations, recommended response | The machine-readable final assessment |
| `report.md` | The same as a readable incident report, with the validation summary and resources | For a human analyst |
| `validation.json` | Schema check, required tools completed, every cited event ID resolved, every passage citation matched, structural rules, and `factual_review: not_evaluated` | Shows the answer is built from real evidence of this run. It does not show that the claims are true; that is the manual audit. |
| `trace.json` | Every model call and tool call in order: event ID, arguments, status, duration, tokens, full result, and exactly what was sent to the model | The execution evidence: shows which tools really ran |
| `investigation.json` | The question, category, status, resources (seconds, model and tool calls, tokens, whether the system prompt was evaluated or cached) and whether it was a diagnostic run | The summary used for scoring and the resource tables |
| `checkpoint-N.json` | Only if the context filled up to `compact_at`: the event index (Python) and the model's notes | Shows what the model kept after compaction |
| `hardware/` (with `--hw-mon`) | `summary.json` (peak memory, CPU, temperature, energy in total and per step, and whether it was measured or estimated), `samples.csv` and graphs | Part 4.2 resource and energy evidence |

The session log `runs/chat/<session>.jsonl` starts with a record of:
- the settings;
- the SHA-256 of the prompt, guides, database, knowledge and model;
- the detector's model ID;
- the git commit and library versions.

## 3. Rerun a selected investigation

```bash
./run.sh replay runs/chat/<session>.jsonl
```

This asks the session's questions again with the settings, category and case it recorded. For each question it
reports whether every step and the answer came out the same, or where they first differ, naming any changed input
first. Each `investigate` run is its own session, so this reruns one selected investigation and shows its tool calls
executing.

## 4. Settings (`configs/system.json`)

| Key | Value | Meaning |
|---|---|---|
| `prompt_path`, `guides_dir` | `src/system/prompt_experiment.txt`, `src/system/guides_experiment` | The system prompt and the tool guides |
| `reply_format` | `plan` | Each reply has `reasoning`, `plan`, then the action |
| `n_ctx`, `n_threads`, `seed`, `sampling` | 8192, 6, 42, temperature 0.7 | Model settings |
| `max_model_calls`, `max_tokens`, `max_seconds` | 20, 12000, 900 | Limits per question. Past a limit, the next reply may only be an answer. |
| `default_limit`, `query_seconds` | 10, 10 | Flows saved per query when no limit is given; query time limit |
| `compact_at` | 0.75 | Compact the conversation once the context is 75% full; `null` turns it off |
| `guide_first` | false | Experimental: offer a tool only after its guide was read (off) |

The limits can be changed per run: `--max-calls`, `--max-seconds`, `--max-tokens`, `--n-ctx` and `--compact-at`.

## 5. Final evaluation (Part 4.1)

```bash
./generate_dataset.sh eval                                            # the held-out pool, labels removed
PYTHONPATH=src .venv/bin/python -m evaluation.select_cases --seed 42   # prints counts only
```

This writes `artifacts/evaluation/questions.jsonl`: 20 label-free questions plus a 21st, the diagnostic. The true
classes go only to `artifacts/evaluator/`, which the running system cannot read. Run every question with the category
fixed:

```bash
sudo ./run.sh investigate --category full_investigation --hw-mon "<question 1..20>"
sudo ./run.sh investigate --category full_investigation --diagnostic no-knowledge --hw-mon "<question 21>"
```

Then score the 20 runs; the diagnostic is left out automatically:

```bash
PYTHONPATH=src .venv/bin/python -m evaluation.score --name improved runs/investigations/INV-<session>-*   # the 20
```

- **What it reports:** decision accuracy (the stated decision, with a 95% Wilson interval), macro F1 and the
  false-positive rate; the same counting only verified investigations (incomplete means a check failed, not a wrong
  decision); tool completion, evidence resolution and the confusion matrix.
- **Unsupported-claim rate:** from the audit, passed as `--audit results/evaluation/audit.json`.
- **Output:** `artifacts/evaluator/scores-<name>.json`.

**Audit and figures** (after the scores):

```bash
PYTHONPATH=src .venv/bin/python -m evaluation.audit_sheet runs/investigations/INV-<session>-*   # rules R1-R4 per claim
PYTHONPATH=src .venv/bin/python -m evaluation.score --name improved --audit results/evaluation/audit.json \
    runs/investigations/INV-<session>-*
PYTHONPATH=src .venv/bin/python -m evaluation.faithfulness --name improved runs/investigations/INV-<session>-*
.venv/bin/python docs/final-report/figures/make_results.py --run "Run 1=results/evaluation/run1" \
    --run "Run 2=results/evaluation/run2" --run "Final run=results/evaluation/improved" \
    --baseline results/evaluation/baseline --improved results/evaluation/improved
```

- `audit_sheet` writes `results/evaluation/audit-sheet.md` (every claim beside the result it cites, and the rule
  results) and `audit.json`. I reviewed and approved the sheet.
- `faithfulness` gives F1-F3: the validator's result, reasoning-to-action agreement and the TreeSHAP erasure tests.
- `make_results.py` draws the run comparison and the baseline-against-improved figure.

The case plan and the scoring rules are in `docs/final-report/evaluation-cases.md`.

## 6. Efficiency comparison (Part 4.2)

The two configurations differ in one thing only: whether the system prompt's state is kept between investigations.

| Configuration | How it runs | System prompt |
|---|---|---|
| Baseline | Each case in its own process: `./run.sh investigate …` | Evaluated for every case (33–41 s in the final runs) |
| Improved | All cases in one process: `./run.sh chat …`, one question per line | Evaluated once, then restored from llama.cpp's cache |

```bash
# improved: the same 20 questions, one process
.venv/bin/python -c "import json;[print(json.loads(l)['question']) for l in open('artifacts/evaluation/questions.jsonl').readlines()[:20]]" \
  | sudo ./run.sh chat --category full_investigation --hw-mon
PYTHONPATH=src .venv/bin/python -m evaluation.score --name improved runs/investigations/INV-<chat session>-*

# baseline, as reported: the first 3 questions, each in its own process (or run them one by one)
head -3 artifacts/evaluation/questions.jsonl | .venv/bin/python -c "import json,sys;[print(json.loads(l)['question']) for l in sys.stdin]" \
  | while IFS= read -r q; do sudo ./run.sh investigate --category full_investigation --hw-mon "$q" < /dev/null; done
PYTHONPATH=src .venv/bin/python -m evaluation.score --name baseline runs/investigations/INV-<baseline folders>
# the same 3 cases from the improved run, then the comparison
PYTHONPATH=src .venv/bin/python -m evaluation.score --name improved-same3 runs/investigations/INV-<chat session>-00{1,2,3}
PYTHONPATH=src .venv/bin/python -m evaluation.score --compare artifacts/evaluator/scores-baseline.json \
                                                             artifacts/evaluator/scores-improved-same3.json
```

The comparison table gives, for each configuration:
- mean time per investigation;
- prompt preparation time;
- input and output tokens;
- model and tool calls;
- peak memory;
- energy, and whether it was measured (RAPL) or estimated (CodeCarbon).

## 7. Tests

```bash
./run.sh test        # fast unit tests with a scripted model (no LLM)
./run.sh llm-test    # checks with the real model; long: about 30-60 minutes on the CPU
```
