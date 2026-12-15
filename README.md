# Network flow investigation system (local, CPU only)

A local open-weight LLM (Qwen3-1.7B, Q8_0 GGUF, through llama-cpp-python on the CPU) answers questions about network flows from the NetsLab 5G-ORAN IDD dataset. It has two tools:

- `query_flows`: the model writes a SQL WHERE condition and gets back a JSON list of matching flows, each with its fields and how it compares with benign training traffic.
- `run_detector`: the model gives the event ID of an earlier `query_flows` result (e.g. `EV-0002`); the harness takes those flows from the scratchpad, runs the random-forest intrusion detector on them and returns a JSON list, one object per flow: `{"flow_id", "benign", "syn_flood", "port_scan", "ftp_bruteforce"}` with the forest's class scores.

Every tool result is kept in a scratchpad under its event ID until `/reset`. Every model and tool call is traced, and each answer is printed with its trace: the model's responses and exactly what was sent back to it.

Needs Python 3.10+ with venv, and a C/C++ compiler and CMake if pip builds llama-cpp-python from source (Ubuntu/Debian: `sudo apt install python3-venv build-essential cmake`).

## The four scripts, in order

| Script | What it does | Writes |
|---|---|---|
| `./setup.sh [model]` | Python environment, the LLM named in `models.json` (default `qwen3-1.7b`; `--list` shows the names) and the dataset file `Network_Dataset.db` from Kaggle (needs `~/.kaggle` credentials). Skips anything already present and checks the dataset's SHA-256. | `.venv/`, `models/<model>/`, `dataset/` |
| `./train_model.sh` | Preprocessing, the leakage-limited train/val/test split and the random-forest detector. Deterministic for a given dataset and seed. | `models/detector/` (the forest, feature spec, benign reference); `artifacts/detector/` (evaluation flows, no labels); `artifacts/evaluator/` (labels, metrics) |
| `./generate_dataset.sh [dev\|test]` | Builds the label-free flow database the system queries, from one pool of the evaluation data. Use `dev` while building; `test` only for the final evaluation. | `system_db/flows.sqlite` |
| `./run.sh chat` | Chat in the terminal. Each answer is followed by its trace: every model and tool call with its event ID, arguments, status, run time and result. `/reset` forgets earlier questions; `/exit` quits. | `runs/chat/<session>.jsonl` |
| `./run.sh test` | Fast unit tests: both tools, scratchpad, flow database, tracing, agent loop with a scripted model, detector build. | |
| `./run.sh llm-test` | LLM checks with the real model: for each question in `tests/system/sql_questions.json`, does Qwen3 write a condition that finds exactly the same flows as the reference condition; and does it query a flow, then point `run_detector` at that query's event ID? Change the questions as the tools and prompt change. | `runs/llm-test/<session>.jsonl` |

Example: `echo "Find flows with the same history as flow case-001773." | ./run.sh chat`

## Where things are

- `src/system/`: the running system. `query_tool.py` (query_flows), `detector_tool.py` (run_detector), `scratchpad.py` (tool results by event ID), `flowdb.py` (the flow database), `trace.py` (tracing), `agent.py` (the loop), `chat.py` (terminal), `prompt.txt` (the system prompt), `llm.py` (llama-cpp wrapper), `describe.py` (plain meanings of Zeek states and history letters, benign percentile bands). Settings: `configs/system.json`.
- `src/detector/`: preprocessing, split and training (`./train_model.sh`). Design and results: `docs/detector-design.md`, `docs/detector-results.md`.
- `src/evaluation/export_flows.py`: the only code that reads `artifacts/evaluator/` (labels); it reads just the pool field to choose flows for `system_db/`. Checking answers against the true classes will look flow IDs up in `labels.jsonl`; that step is not built yet.
- `docs/`: the dataset audit and architecture notes, the attack-class choice, the detector design and results.

The running system never reads `artifacts/evaluator/`: `configs/system.json` refuses any path into it, and `system_db/flows.sqlite` has no label, pool or IP column. The query tool opens the database read-only and may read only the `flows` table.

The previous four-tool agent (detector, traffic inspection, SHAP explanation, knowledge search), its knowledge base and its evaluation case selection are on branch `agent`.
