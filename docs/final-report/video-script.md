# Demonstration video script (Part 5, at most 5 minutes)

**When to record.** Record while running the first baseline case, after the improved run (A) has finished. That run
is a real investigation of a held-out case, so it is both the demo and part of the evaluation. Run baseline cases 2–3
afterwards with the loop at the end of this file.

**Tools.**
- Recorder: SimpleScreenRecorder (installed). Use its pause/resume hotkey, so the 15–25 minutes the model spends
  thinking are not recorded.
- Terminal: set its scrollback to unlimited before you start, so you can scroll back through the whole run.
- Speeding up a clip (optional): `ffmpeg -i clip.mp4 -filter:v "setpts=PTS/8" -an clip-x8.mp4`. Say on screen that
  the clip is sped up.

| Time | Scene | Show (commands) | Say |
|---|---|---|---|
| 0:00–0:35 | **Model and local environment** | `head -6 models.json` · `ls -lh models/qwen3-1.7b/` · `lscpu \| grep "Model name"` · `free -h \| head -2` · `.venv/bin/python -c "import llama_cpp;print(llama_cpp.__version__)"` | Qwen3-1.7B, Q8_0 GGUF, Apache-2.0, run by llama-cpp-python 0.3.38 on the laptop CPU (i7-1355U, no GPU). No cloud model or service. |
| 0:35–1:05 | **Held-out case, request submitted** | `sed -n 1p artifacts/evaluation/questions.jsonl` · then the run command below | The flow table holds only the held-out evaluation pool, without labels. The case was chosen by `select_cases` with seed 42. The category is fixed to a full investigation. |
| 1:05–1:25 | **It starts** (then pause the recorder) | The first model reply: reasoning, plan, `query_flows` call, `EV-0001` / `EV-0002` | Every model reply and every tool call gets an event ID from the harness, not from the model. |
| 1:25–2:55 | **The tools ran: call IDs and evidence** (after the run ends, scroll back up) | Each tool call in the terminal: `query_flows` → `inspect_traffic` (conn_state, history, benign comparison) → `run_detector` (class scores) → `explain_prediction` (TreeSHAP: base value, top features with SHAP values) → `retrieve_knowledge` (passage IDs, source, URL) | Point at each event ID and its result: the detector's prediction, the local explanation, the traffic observations, the retrieved passages. |
| 2:55–3:50 | **Final assessment** | Open `runs/investigations/<ID>/report.md` (VS Code preview: Ctrl+Shift+V), and briefly `response.json` | Decision and class; each claim with its `EV-` IDs; scientific justification citing passages; uncertainty; recommended response. |
| 3:50–4:15 | **Validation** | The report's *Validation* section, or `validation.json` | Schema, required tools completed, every cited event ID resolved, passages matched. `factual_review: not_evaluated`: truth is checked by the manual audit. |
| 4:15–4:50 | **Baseline vs improved resources** | `hardware/power.png` of this run · the output of `score --compare` (below) | The baseline evaluates the system prompt in each process; the improved run restores it from the cache. Time, tokens, calls, memory and RAPL energy per investigation. |
| 4:50–5:00 | **Close** | The repository README | Where the code, the report and the commands are. |

## Commands

```bash
# the first held-out question (scene 2), then run it
Q=$(sed -n 1p artifacts/evaluation/questions.jsonl | .venv/bin/python -c "import json,sys;print(json.loads(sys.stdin.read())['question'])")
echo "$Q"
sudo ./run.sh investigate --category full_investigation --hw-mon "$Q"

# baseline cases 2-3 afterwards (not recorded); or run them one by one
sed -n 2,3p artifacts/evaluation/questions.jsonl | .venv/bin/python -c "import json,sys;[print(json.loads(l)['question']) for l in sys.stdin]" \
  | while IFS= read -r q; do sudo ./run.sh investigate --category full_investigation --hw-mon "$q" < /dev/null; done

# scene 7, once both configurations are scored
PYTHONPATH=src .venv/bin/python -m evaluation.score --compare artifacts/evaluator/scores-baseline.json artifacts/evaluator/scores-improved-5.json
```
