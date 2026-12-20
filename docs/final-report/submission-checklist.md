# Submission checklist (assignment Part 6.2)

| Required | Where | Status | Who |
|---|---|---|---|
| Main report (at most 6 pages, excluding references and appendices) | `docs/final-report/report.md` | Results sections 4.2–4.6 and the conclusion wait for the runs | Claude fills, you approve |
| Link to the repository | Report, top | No remote yet; a public GitHub repository is preferred | You |
| Link to the video (at most 5 minutes) | Report, top | Script: `docs/final-report/video-script.md` | You record |
| One complete sample incident report as a separate file | `docs/final-report/sample/report.md` | After the baseline runs: take it from a baseline case, whose session holds that one question | Claude copies |
| Its machine-readable final assessment | `docs/final-report/sample/response.json`, `validation.json` | As above | Claude |
| The matching JSON/JSONL execution trace with referenced results | `docs/final-report/sample/trace.json` and the session `.jsonl` | As above | Claude |
| Source code | `src/`, `tests/` | Done | |
| Dependency versions | `requirements.txt` (ranges), `requirements-lock.txt` (exact) | Done | |
| Model download link and licence | `HOW_TO_RUN.md`, top table | Done | |
| Configuration and prompts | `configs/system.json`, `src/system/prompt_experiment.txt`, `src/system/guides_experiment/` | Done | |
| Dataset preparation instructions | `HOW_TO_RUN.md` §1, `setup.sh`, `train_model.sh`, `generate_dataset.sh` | Done | |
| Knowledge-source list | `knowledge/SOURCES.md` | Done; its last line "Reviewed by the author: (date)" needs your date | You |
| Commands for local training, evaluation and rerunning the sample | `HOW_TO_RUN.md` §1, §5–6, §3 (`run.sh replay`) | Add the sample's replay command once the sample is chosen | Claude |
| Baseline and improved results with raw resource or energy logs | `results/evaluation/` (`runs/` is git-ignored, so the run folders are copied here) | After the runs | Claude copies |

Not in the repository: `dataset/`, `models/` (downloaded by `setup.sh`), `papers/` (copyrighted PDFs; the report
lists them), `artifacts/` and `system_db/` (rebuilt by the scripts).
