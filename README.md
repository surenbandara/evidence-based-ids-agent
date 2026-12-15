# Local LLM playground (Linux CPU)

Requires Python 3.10+ with venv, internet on first run, and a C/C++ compiler and CMake if pip builds llama-cpp-python from source. On Ubuntu/Debian, if missing: `sudo apt install python3-venv build-essential cmake` (system packages are outside the virtual environment).

Run `bash run.sh` for a model menu, or `bash run.sh qwen3-1.7b`. Use `bash run.sh --list` to list candidates. Example one-shot: `bash run.sh qwen3-1.7b --prompt 'Explain variance.'`. Use `--threads 4 --context 4096 --max-tokens 512` to adjust inference. `/reset` clears conversation; `/exit` quits. No agent tools are registered.

Models are stored in models/<model-name>/ and reused. To use another compatible GGUF, run `bash run.sh --file /path/to/model.gguf` or add a repo and filename pattern to models.json. Repository names and model compatibility must be verified against the publisher; the downloader checks for a unique matching file and reports errors rather than guessing. Review publisher licences before downloading. The LFM model may require a newer llama.cpp backend than your installed binding provides. The /no_think suffix is a Qwen3 prompt-level request, not a guarantee.

First run may take several minutes for compilation and model download. Subsequent runs reuse the venv and local model. Offline runs work once dependencies and weights are installed. Timing printed is wall-clock generation time, not energy. The playground script itself has not been tested on other laptops.

## Intrusion detector

`.venv/bin/python -m detector.build --db dataset/Network_Dataset.db --out artifacts --seed 42` rebuilds the detector. It writes `artifacts/detector/` (what the agent may read) and `artifacts/evaluator/` (labels and metrics, which the agent never reads). Results: `docs/detector-results.md`.

## Investigation agent

The agent is Qwen3-1.7B (Q8_0 GGUF), an open-weight model running locally on the CPU through llama-cpp-python. A harness drives it with four tools: `run_detector`, `inspect_traffic`, `explain_prediction` (TreeSHAP) and `search_knowledge` (BM25 over a small corpus of cited passages). Design: `docs/agent-design.md`. Prompt development on dev cases: `docs/agent-dev-log.md`.

**Install.** `.venv/bin/pip install -r requirements.txt -e .`. The model file goes in `models/qwen3-1.7b/Qwen3-1.7B-Q8_0.gguf` (`bash run.sh qwen3-1.7b` downloads it).

**Knowledge corpus.** `knowledge/passages.jsonl` is committed, so nothing needs fetching. To rebuild it from the sources in `knowledge/sources.json`, run `.venv/bin/python -m agent.corpus --sources knowledge/sources.json --raw knowledge/raw --out knowledge/passages.jsonl --fetch`. Leave out `--fetch` to reuse the pages already in `knowledge/raw/`. `knowledge/SOURCES.md` lists the sources and their licences.

**Configurations.** `configs/baseline.json` (thinking on, free-text JSON, larger budgets), `configs/efficient.json` (thinking off, grammar-constrained JSON, the harness pre-fetches the detector and traffic evidence, compact observations) and `configs/efficient_no_classifier.json` (efficient, with `run_detector` and `explain_prediction` unavailable: the evidence-removal run).

**One case.**

```bash
.venv/bin/python -m agent.investigate --case case-001773 --config configs/efficient.json [--out runs] [--run-id ID]
```

This writes `runs/<run_id>/` with `config.json` (configuration, model hash, library versions), `traces.jsonl` (every model and tool call), `assessments/<investigation_id>.json` and `reports/<investigation_id>.md`. Each assessment has a `rerun` field that holds this command.

**A batch, with energy and peak memory.**

```bash
.venv/bin/python -m agent.run --config configs/efficient.json --cases eval/case_ids.txt --run-id R2-efficient [--no-energy]
```

This also writes `runs/<run_id>/run_summary.json` (per-case time, tokens, calls and energy, plus peak memory) and CodeCarbon's `emissions.csv`. A case that crashes is recorded as `harness_error` and the batch carries on.

**Energy (optional, the author's choice).** CodeCarbon measures CPU energy from Intel RAPL only if `/sys/class/powercap/intel-rapl` is readable. Otherwise it estimates energy from the CPU's TDP, and `run_summary.json` records `energy_mode` as `estimate`. Making it readable needs root and lasts until reboot: `sudo chmod -R a+r /sys/class/powercap/intel-rapl`.

**Evaluation.** The evaluation code is in `src/evaluation/`, the only code that reads labels. The cases were selected once (seed 42) and frozen in `eval/`:

```bash
.venv/bin/python -m evaluation.select_cases --labels artifacts/evaluator/labels.jsonl --predictions artifacts/detector/predictions.jsonl --out eval [--dev]
.venv/bin/python -m evaluation.evaluate --run runs/R1-baseline --run runs/R2-efficient --run runs/R3-no-classifier \
    --labels artifacts/evaluator/labels.jsonl --cases eval/cases.json --predictions artifacts/detector/predictions.jsonl \
    --out eval --audit R1-baseline=4 --audit R2-efficient=8
```

`evaluate` writes `eval/metrics_<run_id>.json` and `eval/results.md`. With `--audit` it also writes `eval/audit_claims_<run_id>.csv` and `eval/audit_investigations_<run_id>.csv` for the manual audit; once those sheets exist, they are never overwritten. Run `evaluate` again after filling them in to add the manual unsupported-claim rate.

**Tests.** `.venv/bin/pytest -q` runs in about a minute, with a scripted stand-in for the model. `.venv/bin/pytest -m slow -q` runs the real model.
