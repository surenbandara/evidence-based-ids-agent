# Demonstration video (Part 5, at most 5 minutes)

**How it is recorded.** After the improved run has finished, the user runs
`docs/final-report/video/record-baseline.sh`. It records the screen while the first baseline case runs, then runs
baseline cases 2–3 without recording. The case is a real held-out investigation, so it is both the demo and part
of the evaluation.
- A full-screen terminal shows `demo_view.py`: the model and machine, the case, then each model and tool call as the
  system records it in the trace (event ID, tool, arguments, the evidence sent back to the model), then the report.
  The viewer only reads files the system writes anyway; it never reads labels.
- ffmpeg records the screen at 2 frames/s into `runs/video/baseline-1-raw.mkv`. Its CPU time during the case is saved
  in `runs/video/ffmpeg-cpu.txt`; the report states it, since that case's time and energy include it.
- Do not use the computer while it records (about 15 minutes); notification banners are turned off meanwhile.

**Editing (Claude, after scoring).** Cut and speed up the waiting with ffmpeg, add a caption to each scene (and say on
screen when a part is sped up), and end with the baseline-versus-improved chart from the scores. The user watches it
before uploading; a short voice-over is optional.

| Scene | Shown | Assignment item |
|---|---|---|
| Model and environment | Qwen3-1.7B Q8_0 GGUF, link and licence; llama-cpp-python version, CPU only; CPU, RAM, OS | open model identifier, local execution environment |
| The request | the first held-out question and the run command; the system's start-up lines (flow database, detector ID, knowledge, limits) | held-out case, submission of the request |
| The investigation | each event: `EV-` ID, tool, arguments, result sent to the model: `query_flows`, `inspect_traffic`, `run_detector`, `explain_prediction` (TreeSHAP), `retrieve_knowledge` (passages) | tools executed with call IDs and evidence; detector prediction, local explanation, traffic, passages |
| The report | `report.md`: decision, claims with `EV-` IDs, justification citing passages, uncertainty, response | final assessment |
| Validation | the report's validation section: required tools, every cited ID resolved | execution validation result |
| Resources | chart: time, tokens, calls, peak memory, energy, baseline vs improved (same 3 cases) | baseline and improved resource use |

## Commands

```bash
# after the improved run: baseline case 1 recorded, then cases 2-3
docs/final-report/video/record-baseline.sh

# once both configurations are scored (the improved run restricted to the same 3 cases)
PYTHONPATH=src .venv/bin/python -m evaluation.score --compare artifacts/evaluator/scores-baseline.json artifacts/evaluator/scores-improved.json
```
