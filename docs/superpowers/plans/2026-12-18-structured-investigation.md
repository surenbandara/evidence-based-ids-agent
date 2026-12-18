# Structured investigations: plan

**Goal:** each request becomes one investigation with an ID. That investigation produces four parts that share the
ID: a structured LLM response, a deterministic validation result, the execution trace, and hardware/resource
results. A readable report is rendered from the response with no extra LLM call.

**Keep as is:** the ReAct loop, the five tools and `tool_guide`, event IDs, the scratchpad, the grammar-constrained
JSON actions, limits, the session manifest and replay, and hardware monitoring. Each question already starts fresh,
so "single request" mostly means naming it an investigation and adding a one-shot command.

Marked **[my call]** = a decision not in the requirements; check these.

## Design

### 1. Investigation = one request
- `investigation_id = INV-<session>-<NNN>`, e.g. `INV-20261218T094923Z-001`.
- New one-shot command: `./run.sh investigate "<question>" [--category C] [--case case-NNNNNN]`. It prints the
  report and exits.
- `./run.sh chat` stays as a loop of independent investigations.
- Context is kept internally only until the investigation ends (already the case).

### 2. Query categories
The six suggested categories, plus `flow_query` **[my call]**, which keeps today's ability to count and list flows
(e.g. "How many flows were rejected?"). Without it those questions would be "unsupported".

| Category | Needs a case | Required successful tools | Answer body |
|---|---|---|---|
| `full_investigation` | yes | query_flows, inspect_traffic, run_detector, explain_prediction, retrieve_knowledge | `assessment` |
| `traffic_comparison` | yes | query_flows, inspect_traffic | `findings` |
| `prediction_explanation` | yes | query_flows, run_detector, explain_prediction | `findings` + `model_prediction` |
| `evidence_summary` | yes | query_flows, run_detector, explain_prediction, inspect_traffic | `findings` |
| `security_knowledge` | no | retrieve_knowledge | `findings` with source citations |
| `flow_query` | no | query_flows | `findings` |
| `unsupported_query` | no | none | `answer` + `limitations` only |

- **Who picks the category** **[my call]**:
  - The model picks it in its **first reply**: the first reply's grammar adds `query_category` (enum) and `case_id`
    (string or null) next to the usual thought and action. This costs no extra model call.
  - For evaluation runs, `--category`/`--case` fix it instead, so the model's choice can't make the run easier.
- **After the first reply, the harness:**
  - checks the case exists in the flows table (deterministic). A missing case is reported to the model, which then
    answers with `insufficient_evidence`;
  - sends a short **category brief** with the first observation: the required tools and the answer fields for that
    category;
  - from then on, allows only that category's answer schema in the grammar.

### 3. Structured response
Common envelope:

```
investigation_id, case_id, query_category, status, answer, assessment | null, findings, limitations, missing_evidence
```

- **Written by the harness (never the LLM):** `investigation_id`, `case_id`, `query_category`, `status`, and every
  citation's document metadata.
- **Written by the LLM**, grammar-constrained, one schema per category:
  - `answer`, `findings` (each `{claim, evidence_ids, source_citations}`), `limitations`, `missing_evidence`;
  - for `full_investigation`, `assessment`:
    - `decision` (benign / attack / insufficient_evidence), `suspected_class`, `severity`;
    - `model_prediction` `{predicted_class, score, evidence_ids}`;
    - `observed_behaviour`, `model_explanation`, `scientific_justification` (claims with evidence);
    - `alternative_explanations`, `conflicting_evidence`, `uncertainty`, `recommended_response`.
- **Lengths are bounded in the grammar:** claim ≤ 200 characters, ≤ 4 claims per list. This bounds output tokens,
  the slowest part on this CPU.
- **Status** (execution, by the harness):
  - `failed`: no valid response (no answer, crash, context full);
  - `incomplete`: a response, but a required tool never succeeded or a limit forced the answer;
  - `completed`: otherwise.
- **Decision** (assessment, by the LLM) is separate. Only `full_investigation` must give one; the other categories
  are never forced into a classification.

### 4. Evidence IDs and citations
- **Evidence IDs = the trace's event IDs (`EV-NNNN`)**, already sent with each tool result. No new ID scheme: the
  trace is the provenance. Only **successful tool results** are evidence; model events, errors and `tool_guide`
  texts are not. The ID is unique within the investigation; globally it is (investigation_id, EV-NNNN).
- **Knowledge citations:**
  - The LLM writes only `{evidence_id, passage_id}`.
  - The harness fills in, from the actual retrieval result and `knowledge/sources.json`: `document_id` (the source
    key, e.g. `RFC4987`), `document_title`, `organisation`, `source_url` and `passage_id`.
  - `section`/`page`/`paragraph_id` are `null`: our 34 passages carry no section or page numbers, and the stable
    `passage_id` stands in for the paragraph, as the requirement allows. Nothing is invented.
- `retrieve_knowledge` results gain `document_id` (looked up in `sources.json`).

### 5. Completion guard [my call]
- **When:** in a `full_investigation`, the model tries to answer `attack` or `benign` while a required tool has not
  succeeded and calls remain.
- **What the harness does:** rejects the answer once and tells the model: "missing evidence: retrieve_knowledge;
  call it, or answer insufficient_evidence".
- **Why:** this prevents the i2 failure (answered without `retrieve_knowledge`). It is deterministic and costs a call
  only when needed.

### 6. Validator (deterministic, after the response)
`validate(response, events, category, investigation_id, case_id) -> dict`, with these sections:
- `schema_validation`: jsonschema (installed, 4.26) against the category's schema.
- `tool_validation`: required tools vs tools that succeeded in this investigation's trace.
- `evidence_validation`:
  - every cited ID resolves to a successful tool event of **this** investigation (IDs from another investigation
    cannot resolve);
  - lists claims without evidence and the resolution rate.
- `source_validation`: each citation's `passage_id` is in the cited `retrieve_knowledge` result, and its document
  metadata equals the retrieval metadata.
- `structural_validation`, category rules:
  - `model_prediction` cites a `run_detector` event whose output for the case has that class and score;
  - `observed_behaviour` cites `inspect_traffic`, and `model_explanation` cites `explain_prediction`;
  - attack ⇒ `suspected_class` set; benign ⇒ null;
  - the cited query, detector and inspection events contain the case;
  - `insufficient_evidence` is structurally valid even when required tools are missing.
- `factual_review: {"status": "not_evaluated"}`: left for the manual audit, never the LLM or Claude.
- No repair loop **[my call]**: the validation result is reported, not fed back. A repair call would cost another
  long LLM call.

### 7. Outputs and hardware monitoring
- `runs/investigations/<INV-id>/` holds:
  - `response.json`, `validation.json`, `report.md`;
  - `trace.json` (this investigation's records, one JSON list);
  - `hardware/` (graphs, `samples.csv`, `summary.json`).
- `investigation.json` combines them: ID, question, response, validation, file paths and resource summary (time,
  tokens, model calls, energy if measured).
- The session log `runs/chat/<session>.jsonl` stays as the full record.
- **Hardware monitoring covers the whole lifecycle:** model preparation (system-prompt warm-up), every step,
  validation and report rendering. New shaded steps: `prepare`, `validate`, `report`. They are written as trace
  `step` records, not events, so event numbering does not change.

### 8. Readable report (deterministic Markdown)
- **Contents, in order:**
  - header: ID, case, category, status, decision;
  - the answer;
  - each section's claims with `[EV-0004]` citations;
  - sources: passage ID, title, organisation and URL per citation;
  - a validation summary;
  - resource use.
- Printed by `chat`/`investigate` instead of raw JSON.

### 9. Prompt
- **Added:**
  - the categories and when to use each;
  - "cite the event IDs of successful tool results for every claim";
  - "cite passages as {evidence_id, passage_id}";
  - decision vs `insufficient_evidence`.
- Per-category answer fields come in the category brief, so the system prompt does not grow much.
- The four worked examples are updated to the new first reply and structured answers.
- **Final answer token limit:** structured answers are longer. The final answer call gets `max_answer_tokens`
  (config, default 1200); actions keep 600. Expect the final call to take about 60–90 s on this CPU, and report that
  cost.

## Tasks (test first, in this order)

1. **Categories:** `src/system/categories.py` (the table above); the first-reply schema; the category brief; the case
   check; `--category`/`--case`. Tests with the fake model.
2. **Answer schemas and envelope:** `src/system/response.py`: per-category schemas; harness fields; citation
   enrichment; `document_id` from `sources.json` in `knowledge_tool.py`. Tests: schema compiles to a llama.cpp
   grammar; enrichment never invents fields.
3. **Status and completion guard** in `agent.py`. Tests: each status; the guard fires once, then allows
   `insufficient_evidence`.
4. **Validator:** `src/system/validator.py`. Tests: one passing response per category, plus one failing case per
   check (unresolved ID, ID from another investigation, error event cited, wrong passage, wrong predicted class,
   missing tool).
5. **Investigation outputs:** IDs; `runs/investigations/<id>/`; trace `step` records; the monitor covering
   prepare/validate/report; `./run.sh investigate`. Tests: all four parts written with the same ID.
6. **Report renderer:** `src/system/report.py`. Test: every claim's citations and every source appear.
7. **Prompt and guides** updated; replay compares structured responses.
8. **Real-model tests:** one question per category, checking the category picked, the required tools and that
   validation passes; the investigation test also checks the validator. ~25 min CPU, **run only after asking**.
9. **README.**

**Verification:** the fast suite after each task; the real-model run at the end (with your go-ahead); one demo
investigation per category, with its four outputs shown to you.

**Time:** about a day of work, leaving 19–20 Dec for evaluation, the evidence-removal experiment, baseline vs
efficient, the report and the video. If time runs short, tasks 1–6 are the core; 7–9 can be trimmed.
