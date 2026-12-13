# Investigation Agent: Design

**Date:** 2026-12-14
**Status:** approved 2026-12-14
**Covers:** Parts 2–4 of the exercise: the agent and its harness, the traces and reports, and the evaluation. The detector (Part 1) is built; see [detector-design.md](detector-design.md) and [detector-results.md](detector-results.md).

Tags:
- **[assignment]**: required by the exercise brief
- **[decided]**: chosen by the author earlier
- **[proposed]**: put forward here; approving this document confirms it

---

## 1. Purpose

Given only an opaque case ID, the agent investigates one network flow. It collects evidence through tools and ends with:
- one of `benign`, `syn_flood`, `port_scan`, `ftp_bruteforce` or `insufficient_evidence`
- a certainty level
- a grounded justification in which every claim cites the evidence it rests on

A harness controls the loop. It runs the tools, enforces budgets, records every step as a trace, validates the final answer against the evidence, and renders an incident report.

Why the care: the assessment is about *evidence-based* investigation with a *small local* model, measured for both quality and energy. Three findings from the detector work shape this design:
- **The detector is almost always right on ordinary cases** (test macro F1 0.9996). So the agent's value shows less in raw accuracy and more in three places:
  - grounded, checkable justifications
  - honest handling of conflicting or missing evidence
  - the cost of producing them
- **The detector's high score rests mostly on how each attack tool builds its SYN packets**: client bytes per packet are 40 for SYN flood and 44 for port scan. The agent must be able to state the observed behaviour plainly, so the justification shows what the decision rests on.
- **The hard cases are known in advance:**
  - **FTP refusals to port 6969:** the detector says `port_scan` with high scores, but the session label is FTP brute force
  - **scan probes with normal-sized SYNs**
  - **29 identical benign/attack rows**

## 2. Goals

1. **One local agent [assignment]:** Qwen3-1.7B, run on this laptop's CPU, investigating one case per run through four tools.
2. **A harness with hard limits [assignment]:** tool calls, tokens and wall time, with defined behaviour for tool failures, invalid model output and exhausted budgets.
3. **At least one investigation where conflicting or incomplete evidence leads to a follow-up call or an `insufficient_evidence` decision [assignment].** It must be visible in a trace and in the demo.
4. **JSONL traces [assignment]** with investigation ID, call ID, tool, arguments, timestamp, status, duration and result.
5. **For every investigation [assignment]:** evidence IDs, a validation step and a rerun command.
6. **A structured final assessment (JSON) and a rendered incident report (Markdown) [assignment].** The justification has four sections: observed behaviour, model evidence (explained class and output scale), security interpretation (passage ID and source), and uncertainty.
7. **An evaluation on at least 20 held-out cases covering all classes [assignment]:**
   - the required metrics
   - a manual audit
   - one evidence-removal experiment
   - a comparison of a baseline and an efficiency-improved configuration on latency, tokens, calls, peak memory and energy
8. **Everything rebuilt or rerun from commands**, and explainable by the author in the interview.

## 3. Non-goals

- A chat interface or a long-running service. Investigations are batch command-line runs.
- Fine-tuning the model.
- More than two configurations beyond the required pair. An extra ablation is optional (section 9.5).
- Live network capture. Cases come only from the detector's case store.
- Internet access at run time. The knowledge corpus is local.

## 4. Anti-goals: failure even if everything runs

- **The agent sees a label or a label-derived field**, through any tool, prompt or file path. This includes the evaluator-only folder `artifacts/evaluator/`, the case selection list (which records classes), and source IPs or uids.
- **A proprietary model anywhere in the submitted system:** as the agent, a baseline, a judge or a live backend. Claude may help write the code; it must not judge outputs or do the manual audit.
- **A justification claim that cites no evidence**, or cites evidence the agent never received, passing validation unflagged.
- **The final report states facts the model did not produce from evidence.** The report is rendered from the validated assessment; the renderer adds no new claims.
- **Classifier scores presented as the agent's certainty.** They are separate fields with separate meanings.
- **Prompts tuned on test cases.** Development uses the `dev` pool only.
- **Evaluation numbers that cannot be traced back** to a trace file and a rerun command.

## 5. Constraints

- **Deadline:** 2026-12-20 23:59 (Ireland). Proposed schedule:

| Date | Work |
|---|---|
| Dec 14 | Design and plan |
| Dec 15–16 | Build, including the knowledge corpus |
| Dec 17 | Evaluation runs (baseline overnight) |
| Dec 18 | Manual audit and metrics |
| Dec 18–19 | Report and video |
| Dec 20 | Buffer |

- **Machine:** Intel i7-1355U (12 threads), 30 GB RAM, no usable GPU.
- **Model speed:** measured on 2026-12-14 with Qwen3-1.7B Q8_0, 6 threads: about 19 generated tokens per second, warm.
- **Constrained output:** also checked on 2026-12-14. With a JSON schema passed through `response_format`, the model returned one valid, schema-conforming action (72 tokens, 6.4 s, cold).
- **Model [decided]:** Qwen3-1.7B, file `models/qwen3-1.7b/Qwen3-1.7B-Q8_0.gguf` (already downloaded), run through `llama-cpp-python` 0.3.38 (already installed). Open weights, Apache-2.0.
- **New libraries** (open source, pinned in `requirements.txt`): `shap` for TreeSHAP and `codecarbon` for energy.
- **Energy counters:** the CPU's RAPL energy counter (`/sys/class/powercap/intel-rapl:0/energy_uj`) is readable only by root.
  - **Without access**, CodeCarbon falls back to an estimate based on the CPU's rated power. That estimate is labelled as such in the report.
  - **With access**, measurement is direct. It needs the author to run `sudo chmod -R a+r /sys/class/powercap/intel-rapl` before the measured runs; this resets on reboot.
  - The harness records which mode CodeCarbon used.
- **Inputs:**
  - Agent-readable: `artifacts/detector/` (model, feature spec, benign reference, case store), plus the local knowledge corpus.
  - Evaluator-only: `artifacts/evaluator/labels.jsonl`, read by the evaluation scripts only after the runs finish.

---

## 6. Agent and harness

### 6.1 Loop [proposed]

A ReAct-style loop (Yao et al., 2023): each model turn produces a short **thought** and one **action**. The harness executes the action and returns an **observation**.

1. The harness builds the prompt: a system message (role, rules, tool list, output format, one short worked example) plus the task "Investigate case `<case_id>`".
2. Each model turn returns one JSON object: either `{"thought": str, "action": <tool name>, "args": {...}}` or `{"thought": str, "action": "final", "assessment": {...}}`.
3. The harness validates the action against the tool's argument schema, runs the tool with a timeout, gives the result an **evidence ID** (`E1`, `E2`, … per investigation), writes a trace event and appends the observation to the conversation.
4. When the model sends `final`, the harness runs the **validator** (6.5).
   - If validation fails, the model gets one revision turn, with the list of errors.
   - The validated (or last) assessment is saved, and the report is rendered.
5. If a budget runs out (6.3), the harness asks for a final assessment once with the evidence gathered so far. If that fails, it writes a fallback assessment.

Qwen3's thinking text, when present, is saved in the trace but left out of later prompts, as the Qwen3 model card recommends for multi-turn use.

### 6.2 Tools [assignment: detector plus at least 2 others; proposed: all four]

The harness checks every argument before running a tool:
- `case_id` must match `^case-\d{6}$` and exist in the case store
- `class` must be one of the four classes
- `top_k` is between 1 and 8
- `query` is 3–200 characters

Tools never take file paths from the model. They are built at start-up with fixed paths to agent-readable files only.

| Tool | Arguments | Returns (the observation) |
|---|---|---|
| `run_detector` (required) | `case_id` | `predicted_class`; all four class scores; `runner_up`; `margin` (top score minus second score); `low_margin` flag (margin < 0.2); `model_id`; and a fixed note that scores are uncalibrated classifier outputs, not certainty. Predicts live from the stored feature vector |
| `inspect_traffic` | `case_id` | The observable fields: protocol, service, duration, bytes and packets in each direction, client and server IP bytes per packet (headers included, computed as in the detector features), connection state, `history`, destination port and port range, HTTP summary. Each field is decoded into words, e.g. `Sr` → "client sent SYN; server replied RST"; `REJ` → "connection attempt rejected". Each is also compared with the benign reference: the percentile band for numbers ("below the benign 1st percentile"), and the share of benign training flows with that value for categories ("`REJ` occurs in 0.03% of benign training connections"). States facts only, with no class-specific rules |
| `explain_prediction` | `case_id`, optional `class` (default: the predicted class), `top_k` (default 5) | TreeSHAP for that class: `explained_class`, `output_scale` (`"probability"`), `base_value`, the top-k features (name, plain-language description, feature value, SHAP value), the sum of the remaining features, and an additivity check (base + sum of all contributions = that class's score, within 1e-5). Asking for a non-predicted class is the follow-up for conflicting evidence ("what argues for the runner-up?") |
| `search_knowledge` | `query`, `top_k` (default 3) | The top passages from the local corpus (6.4) by BM25 score: `passage_id`, `source` (title, organisation, URL), the passage text and the score |

All tools are deterministic.

Each observation comes in two forms:
- **full**: the complete JSON
- **compact**: a few lines of text, numbers rounded to 3 significant digits

The configuration chooses which form the model sees (section 8). The trace always stores the full result.

### 6.3 Budgets and failure behaviour [assignment; values proposed]

| Limit | Baseline | Efficient |
|---|---|---|
| Tool calls per investigation | 8 | 6 |
| Model calls per investigation | 12 | 8 |
| Generated tokens per investigation (sum over model calls) | 8,000 | 2,500 |
| Generated tokens per model call | 1,536 | 512 (768 for the final answer) |
| Wall time per investigation | 900 s | 240 s |
| Timeout per tool call | 10 s | 10 s |
| Context window (`n_ctx`) | 8,192 | 8,192 |

| Situation | Behaviour |
|---|---|
| Model output is not valid JSON, or names an unknown tool, or has bad arguments | Not executed. The trace records status `rejected`, and the error goes back to the model as an observation. It counts as a model call. After **2 rejections in a row**, the investigation ends with status `agent_error` and the fallback assessment |
| A tool raises an error or times out | The trace records status `error` or `timeout`. The model sees "tool failed: <reason>" and may retry that tool once. The final assessment must list the missing evidence under uncertainty; the validator checks this |
| The model sends `final` without having run `run_detector`, when the detector is available | Rejected once with "run the detector first". A second time triggers the fallback |
| A budget is exhausted | The harness sends one closing request: "budget exhausted; give your final assessment from the evidence so far", with 768 tokens. If that fails validation or parsing, the fallback assessment is written |
| Fallback assessment | Decision `insufficient_evidence`, certainty `low`, status `budget_exhausted` / `agent_error`, listing the evidence that exists. Written by the harness, not the model, and marked as such |
| The validator fails after the revision turn | The assessment is kept with `validation.status = "fail"`. The claims that failed are marked unsupported in the report and counted in the metrics |

### 6.4 Knowledge corpus [proposed]

The corpus lives at `knowledge/passages.jsonl`, about 30–40 passages, committed with `knowledge/SOURCES.md`.

Each passage has:
- `passage_id`, for example `MITRE-T1046-01` or `RFC4987-03`
- `source`: title, organisation, URL, retrieval date, licence note
- `text`: a **verbatim** excerpt of about 40–150 words

The passages are built once, at build time, by fetching the sources below. The author reviews them; there is no internet access at run time.

| Topic | Sources |
|---|---|
| Our classes | MITRE ATT&CK T1499.001 (OS exhaustion flood), T1046 (network service discovery), T1110.001 (password guessing); RFC 4987 (SYN flooding and mitigations); Nmap reference guide (SYN scan, port states); RFC 959 (FTP login sequence and reply codes 220, 331, 530) |
| Reading flows | Zeek `conn.log` documentation (`history` letters, `conn_state` values); RFC 9293 (TCP header, options, MSS); RFC 791 (minimum IPv4 header) |
| Distractors, so retrieval must discriminate | ATT&CK T1498.001 (direct network flood), T1499.002 (service exhaustion flood), T1595.001 (scanning IP blocks), T1110.003 (password spraying) |

Licences:
- MITRE ATT&CK, the RFCs and the Zeek documentation allow reuse with attribution.
- The Nmap guide is quoted in short excerpts with attribution.

Retrieval is **BM25** over lowercased word tokens, implemented in the agent package (about 30 lines): no embedding model, CPU only, deterministic, easy to explain.

### 6.5 Final assessment and validation [assignment: structure and validation; fields proposed]

The final assessment, produced by the model and completed by the harness:

```json
{
  "investigation_id": "...", "case_id": "case-004217", "config": "efficient",
  "decision": "syn_flood | port_scan | ftp_bruteforce | benign | insufficient_evidence",
  "certainty": "high | medium | low",
  "certainty_reason": "...",
  "detector": {"predicted_class": "...", "class_scores": {...}, "margin": 0.0, "model_id": "...", "evidence_id": "E1"},
  "justification": {
    "observed_behaviour": [{"claim": "...", "evidence_ids": ["E2"]}],
    "model_evidence": {"explained_class": "...", "output_scale": "probability", "claims": [{"claim": "...", "evidence_ids": ["E3"]}]},
    "security_interpretation": [{"claim": "...", "passage_ids": ["RFC4987-02"], "evidence_ids": ["E4"]}],
    "uncertainty": [{"claim": "...", "evidence_ids": ["E1"]}]
  },
  "status": "completed | budget_exhausted | agent_error",
  "validation": {"status": "pass | pass_with_warnings | fail", "errors": [], "warnings": []},
  "budgets_used": {"tool_calls": 0, "model_calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "seconds": 0.0},
  "rerun": "python -m agent.investigate --case case-004217 --config configs/efficient.json"
}
```

The model writes `decision`, `certainty`, `certainty_reason` and `justification`. The harness fills in the rest from the trace.

The decision rules, which go in the system prompt (certainty is **not** the classifier score):

| Certainty | When |
|---|---|
| **high** | The detector's margin is at least 0.5, the observed behaviour matches a retrieved description of the predicted class, and no tool failed |
| **medium** | Detector and behaviour agree, but the margin is between 0.2 and 0.5, or one supporting piece is missing |
| **low** | Any unresolved conflict or missing key evidence. In that case `insufficient_evidence` is preferred over a guess |

Conflict policy:
1. If `low_margin` is set, or the observed behaviour contradicts the retrieved description of the predicted class, the agent must make at least one follow-up call before deciding: `explain_prediction` for the runner-up class, or `search_knowledge` for the alternative.
2. If the conflict remains, the decision is `insufficient_evidence`.

**The validator** is deterministic code; no model takes part. Each check produces an error (E) or a warning (W):
1. (E) The assessment matches the JSON schema.
2. (E) `run_detector` was called successfully, unless the detector was unavailable. In that case the uncertainty section must mention it.
3. (E) Every claim cites at least one evidence ID, and every cited ID belongs to a successful tool result in this investigation.
4. (E) Every number in a claim's text appears in a cited result. The comparison rounds to the precision shown in the observation, allows 1% relative tolerance, and treats a value written as a percentage as that value divided by 100.
5. (E) Every `passage_id` was returned by a `search_knowledge` call in this investigation, and its claim cites that call's evidence ID.
6. (E) `model_evidence.explained_class` equals the class in a cited `explain_prediction` result, and `output_scale` is `"probability"`.
7. (W) The decision differs from the detector's prediction but is not `insufficient_evidence`, and no uncertainty claim cites the conflicting evidence.
8. (W) `low_margin` was set, or a tool failed, and certainty is still `high`.
9. (W) `low_margin` was set and no follow-up call was made.

### 6.6 Traces [assignment]

There is one JSONL file per run, `runs/<run_id>/traces.jsonl`, with one event per line:

```json
{"run_id": "...", "investigation_id": "...", "call_id": "C7", "step": 3, "type": "tool | model | validation | final",
 "caller": "model | harness", "tool": "explain_prediction", "arguments": {...},
 "timestamp": "2026-12-17T10:01:02.345Z", "status": "ok | error | timeout | rejected",
 "duration_ms": 41.2, "evidence_id": "E3", "result": {...},
 "tokens": {"prompt": 0, "completion": 0}}
```

- Model events store the raw output, including any thinking text, plus the token counts.
- Each run's folder also stores:
  - `config.json`: the full configuration, model file SHA-256 and `model_id`, library versions, seed and thread count
  - `assessments/<investigation_id>.json`
  - `reports/<investigation_id>.md`
- The incident report is rendered by a template, never by the model. It contains:
  - the case ID, decision, certainty and reason
  - an evidence table (ID, tool, arguments, status, key values)
  - the four justification sections with their citations, with failed claims visibly marked
  - the validation result
  - suggested next steps from a fixed table per decision, each citing a corpus passage (for example SYN cookies from RFC 4987 for `syn_flood`)
  - the rerun command and the trace path

---

## 7. Isolation from labels [assignment]

- The tools receive only `artifacts/detector/` and `knowledge/`. At start-up the harness refuses any configured path containing `evaluator`.
- Case IDs carry no class information. That was fixed in the detector review: IDs are shuffled from uid order.
- **The evaluation case list** (section 9.1) records why each case was picked, so it lives under `eval/`, which the investigation code never reads. Investigations receive only the case IDs.
- **Prompts and the worked example** are developed on `dev` cases only. Evaluation cases are picked once, with a fixed seed, and frozen before any evaluation run.

---

## 8. Baseline and efficient configurations [assignment: a pair; contents proposed]

Both use the same model file, tools, corpus, validator and seed, so the differences come only from how the agent is run:

| Setting | Baseline (Qwen3 defaults, plain ReAct) | Efficient |
|---|---|---|
| Thinking mode | On (Qwen3's default) | Off (`/no_think`) |
| Sampling | temperature 0.6, top-p 0.95, top-k 20 (Qwen3's thinking-mode recommendation), seed 42 | temperature 0.7, top-p 0.8, top-k 20 (non-thinking recommendation), seed 42 |
| Output format | Free text. JSON is parsed after `</think>`; a parse failure costs a rejected turn | **Grammar-constrained JSON** (`llama-cpp-python` `response_format` with a JSON schema), so every turn parses |
| First steps | The model chooses every tool call | **The harness runs `run_detector` and `inspect_traffic` first**, because every investigation needs both. The model starts with that evidence and chooses everything after: what to explain, what to search, whether to follow up, when to stop |
| Observations | Full JSON | Compact text |
| Budgets | As in 6.3, baseline column | As in 6.3, efficient column |
| Threads | 6 | 6 |

Prompt prefixes are reused in both configurations: `llama-cpp-python` keeps the conversation's computed state between turns.

---

## 9. Evaluation [assignment]

### 9.1 Cases [proposed]

`eval/select_cases.py` picks the cases once (seed 42) and writes `eval/cases.json`:

| Set | Cases | How picked |
|---|---|---|
| **Main** | 28 | 6 per class at random from the `test` pool (24), plus the 4 `test` cases with the smallest detector margin that aren't already chosen. Picking by margin uses detector output, not labels |
| **Hard** | 4 | Random from the `hard_case_ftp_6969` pool. Reported separately: their label is FTP brute force, but the flow itself shows only a refused probe, so `port_scan` or `insufficient_evidence` are both defensible outcomes, discussed in the report |

### 9.2 Runs [proposed]

Each run is its own process, so peak memory is per configuration.

| Run | Configuration | Cases |
|---|---|---|
| R1 | Baseline | Main + Hard (32) |
| R2 | Efficient | Main + Hard (32) |
| R3: evidence removal | Efficient, with the classifier unavailable: `run_detector` and `explain_prediction` return "tool unavailable" | Main (28) |

R3 tests whether the agent stays grounded when model evidence is missing. Expected: more abstentions and lower certainty, and no justification claims that cite model evidence. Both model tools are removed because SHAP would otherwise reveal the detector's verdict.

### 9.3 Metrics [assignment: names; definitions proposed]

Computed by `python -m agent.evaluate --run runs/<run_id>`, which joins the assessments with `artifacts/evaluator/labels.jsonl`:

| Metric | Definition |
|---|---|
| Agent accuracy | correct decisions / cases; `insufficient_evidence` is never correct |
| Macro F1 | over the four classes, with `insufficient_evidence` as a fifth predicted label, so abstaining lowers recall |
| Selective accuracy | correct / cases that were decided |
| False-positive rate | benign cases decided as an attack / benign cases |
| Abstention rate | `insufficient_evidence` / cases |
| Tool completion | tool calls with status `ok` / tool calls executed. Also reported without the R3 injected failures |
| Evidence resolution | cited evidence IDs that resolve to a successful result in the same investigation / all cited IDs |
| Unsupported-claim rate (automatic) | claims failing validator checks 3–6 / all claims |
| Unsupported-claim rate (manual) | claims the author marks unsupported / claims audited (9.4) |
| Efficiency, per investigation | wall time (median and mean), prompt and completion tokens, model calls, tool calls |
| Efficiency, per run | peak resident memory (MB) and energy (kWh, CodeCarbon, with its measurement mode recorded), also per investigation |

The detector alone on the same cases is reported alongside as a reference row.

### 9.4 Manual audit [assignment]

The author audits 12 investigations: 8 from R2 and 4 from R1, including at least 2 hard cases and 2 low-margin cases.

`agent.evaluate` writes `eval/audit_<run_id>.csv`, with one row per claim: investigation, section, claim, cited evidence, the relevant evidence excerpt. The author fills in:
- `supported`: yes / partly / no
- per investigation: `decision_reasonable` and `uncertainty_appropriate`

No language model judges anything.

### 9.5 Optional, only if time allows

- An ablation that turns on the efficient settings one at a time (thinking off; then grammar; then pre-fetch; then compact observations), on the 28 main cases.
- A detector variant without the bytes-per-packet features, to show how much the packet-size fingerprint carries.

---

## 10. Code layout [proposed; names left to the builder]

| Location | Contents |
|---|---|
| `src/agent/` | `config` (loads `configs/*.json`), `llm` (llama-cpp wrapper: thinking switch, grammar, token counts, prompt reuse), `tools` (the four tools and argument checks), `knowledge` (corpus loading and BM25), `harness` (loop, budgets, failures), `trace` (JSONL writer), `validate`, `report`, and the command-line modules `investigate` (one case), `run` (a case list, with CodeCarbon and peak memory) and `evaluate` (metrics and audit sheet) |
| `configs/` | `baseline.json`, `efficient.json` |
| `knowledge/` | `passages.jsonl`, `SOURCES.md` |
| `eval/` | `select_cases.py`, `cases.json` |
| `runs/` | Git-ignored. Selected sample traces, one assessment and one report are copied to `docs/samples/` for submission |

**Tests:**
- Harness logic (budgets, rejections, failures, validator, trace schema, label isolation) is tested with a **scripted fake model** that returns predefined actions, so the tests run in seconds and are deterministic.
- Tools are tested against the synthetic detector build from the detector tests.
- One optional smoke test runs the real model on one dev case.

## 11. Left to the builder

- Prompt wording and the single worked example (built from a dev case), as long as the rules in 6.5 are stated.
- Exact JSON schemas and grammar, file formats beyond those given, logging.
- The BM25 parameters (k1, b).
- How the 30–40 passages are cut from each source, within the size limits.

## 12. Deliverables this produces for the report and video

- A sample incident report, its final assessment JSON and its trace: one clear case, plus one conflicting-evidence case.
- A metrics table for R1, R2 and R3.
- An efficiency table for R1 versus R2.
- Audit results.
- Rerun commands for every investigation.
