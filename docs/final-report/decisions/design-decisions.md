# Design decisions

This is my record of the decisions I made while building the agent: what the problem was, what I decided and why,
and what the runs then showed. It describes the system as it is now (branch `system`); where I changed my mind, the
earlier decision and the reason for the change are kept.

All runs used Qwen3-1.7B Q8_0 on the laptop CPU, temperature 0.7 and seed 42. Each run is a single run, so its
numbers are examples, not averages. Development runs used the development pool (13,104 flows); run folders are under
`runs/` (not committed). The evaluation runs are copied to `results/evaluation/`.

**The system at a glance**

| Part | Now |
|---|---|
| Model | Qwen3-1.7B, GGUF Q8_0, llama-cpp-python 0.3.38, CPU only (6 threads), context 8,192 tokens |
| Loop | ReAct with a plan: every reply is JSON with `reasoning`, `plan`, `action`, `args`, under a grammar |
| Prompt | `prompt_experiment.txt`: how the system works, every column and coded value, one line per tool, no examples |
| Tools | `query_flows`, `inspect_traffic`, `run_detector`, `explain_prediction` (TreeSHAP), `retrieve_knowledge`, plus `read_scratchpad` and `tool_guide` |
| Limits | 20 model calls and 900 s per investigation; 12,000 tokens per reply; compaction at 75% of the context |
| Category | chosen by the model for free questions; fixed to `full_investigation` for the evaluation |
| Answer | final: validated and reported, never turned back (section 4.4) |
| Part 4.2 pair | the cached system prompt, off (a process per case) versus on (one process) |

---

## 1. Architecture

### 1.1 The language model coordinates; tools compute
- **Problem:** a language model cannot reliably compute intrusion predictions, feature attributions or database
  statistics. Asked to produce them, it produces plausible numbers.
- **Decision:** the LLM plans, chooses tools, interprets their results and writes the answer. Everything that can be
  computed is computed by a tool.

| Component | Responsibility |
|---|---|
| Local LLM | planning, tool choice, interpretation, the structured answer |
| Flow database and `query_flows` | the real flows and how many match a condition |
| `inspect_traffic` | what the traffic shows, compared with a benign reference |
| `run_detector` | the random forest's class scores |
| `explain_prediction` | TreeSHAP: the signed contribution of each feature to the prediction |
| `retrieve_knowledge` | passages from a local collection of security sources |
| Scratchpad | every full tool result, read back on demand |
| Validator | deterministic checks of the answer against the saved results |
| Trace and hardware monitor | every event, its time and tokens; CPU, memory, energy |

```mermaid
flowchart TD
    U[Question] --> L[Local LLM: reasoning, plan, action]
    P[System prompt, cached] --> L
    L --> T[Tools]
    T --> S[Scratchpad: full results under event IDs]
    S --> O[Short observation + still needed + budget]
    O --> L
    L --> A[Structured answer, grammar-constrained]
    A --> V[Validator]
    V --> R[response.json, validation.json, report.md, trace]
    T --> H[Trace and hardware monitor]
```

### 1.2 A small local model
- **Decision:** a quantised model that runs on my laptop CPU (13th-gen Intel Core i7-1355U): Qwen3-1.7B, Q8_0.
- **Why:** the assignment requires an open, local model; local execution keeps the network data on the machine and
  lets me measure what an investigation costs on modest hardware. This is a design aim, not a privacy guarantee.
- **Why this one:** Apache-2.0 weights with a GGUF file from its publishers; 1.8 GB at 8 bits, and the process peaks
  at about 3 GB, so it runs on a laptop without a GPU; Qwen3 has a non-thinking mode and is evaluated on agent tasks
  (Qwen Team, 2025).
- **Not done:** I did not compare language models. `models.json` also names Qwen3-4B and LFM2.5-1.2B; trying the 4B
  model is future work (section 5). The detector choice is argued in `docs/final-report/intrusion-model.md`, section 6.

### 1.3 ReAct with an explicit plan
- **Problem:** a plain ReAct loop can keep choosing actions without a goal or a check that it is making progress.
- **Decision:** every reply has `reasoning` (no length cap), then `plan` (up to 6 steps of up to 200 characters),
  then `action` and `args`; the plan is rewritten after each result. There is no separate planning call, to save CPU.
- **Why these caps:** in llama.cpp the grammar crashes on any string `maxLength` of 300 or more, so a text field is
  either uncapped or at most 200 characters.
- **Thinking mode:** Qwen3's thinking mode cannot run under the JSON grammar, which forces the reply to start with
  `{`. The `reasoning` and `plan` fields take its place, so "thinking on versus off" is not a possible comparison.

### 1.4 Question categories and required tools
- **Problem:** not every question needs a full investigation; counting flows needs no detector or literature.
- **Decision:** a question has a category, and the category sets the answer's fields and the tools that must succeed.

| Category | Required tools |
|---|---|
| `flow_query` | query_flows |
| `traffic_comparison` | query_flows, inspect_traffic |
| `prediction_explanation` | query_flows, run_detector, explain_prediction |
| `evidence_summary` | query_flows, run_detector, explain_prediction, inspect_traffic |
| `security_knowledge` | retrieve_knowledge |
| `full_investigation` | all five: query, inspection, detection, explanation, knowledge |
| `unsupported_query` | none: the answer explains why the data cannot answer it |

- The model names the category in its first reply. For the evaluation I fix it (section 3.7).

### 1.5 Real flow IDs only
- **Problem:** without an ID in the question, early runs invented placeholders such as `case-NNNNN`.
- **Decision:** the model uses only IDs given in the question or returned by a successful query; it discovers
  candidates with conditions on real columns; it runs the detector before calling a flow an attack; and the order of
  flow IDs means nothing (they are shuffled).

### 1.6 A label-free database, with its limits stated
- **Decision:** the agent's flow table has no labels, so a class can only come from the detector. The prompt lists
  every column and every coded value (for example `proto` and `conn_state` are text: `conn_state = 'REJ'`, not
  `conn_state = 5`).
- **Limits I state rather than work around:**
  - no timestamps, and case IDs are shuffled: "first", "after" and "in the next five minutes" cannot be answered;
  - no IP addresses or payloads: no attacker can be named;
  - the knowledge base (34 passages from MITRE ATT&CK, IETF RFCs, the Nmap guide and the Zeek documentation) has
    no O-RAN material.

### 1.7 An external scratchpad
- **Problem:** sending every result to the model fills its context quickly.
- **Decision:** each tool result is saved in full under its event ID; the model gets a short observation and reads
  more with `read_scratchpad` (by event ID, page, flow ID or fields). A query sends the match count and the saved
  flow IDs, not the rows.
- A scratchpad read is not new evidence: a claim cites the original event that produced the data.

```mermaid
flowchart LR
    L[LLM] --> T[Tool]
    T --> S[Scratchpad: full result]
    T --> O[Short observation + event ID]
    O --> L
    L --> Q[read_scratchpad]
    Q --> S
```

### 1.8 No sandboxed code execution
- I considered a general Python tool and decided against it: the query tool, the scratchpad and the analysis tools
  cover the tasks, and arbitrary code would widen what can go wrong for no gain here.

---

## 2. Evidence and validation

### 2.1 Detection and explanation are separate
- **Decision:** a random forest classifies the flow; TreeSHAP explains that prediction (details in
  `docs/detector-design.md` and `docs/final-report/intrusion-model.md`). The model interprets the numbers and never
  computes them.
- An explanation should cover the predicted class and score, the feature values, the base value and signed
  contributions, the strongest feature for and against, and how the traffic differs from benign traffic.
- A SHAP value explains the classifier's output, not what caused the traffic, and the scores are not calibrated
  probabilities.

### 2.2 Several kinds of evidence, kept apart

| Source | Question it answers |
|---|---|
| Detector | what does the trained model predict? |
| TreeSHAP | which features pushed that prediction, and which way? |
| Traffic inspection | what did the connection actually do? |
| Benign reference | how does that differ from typical benign traffic? |
| Security sources | does the interpretation agree with the literature? |

The answer keeps observations, predictions, attributions and the scientific justification in separate sections.

### 2.3 Event IDs and two kinds of citation
- Every model reply and tool call gets an event ID from the harness (`EV-0001`, …), never from the model. Only
  successful tool results can be cited.
- `evidence_ids` cite tool results; `source_citations` cite a passage as `{evidence_id, passage_id}`, where the
  evidence ID is the retrieval that returned it. The harness adds the source's title, organisation and URL from the
  actual retrieval. Section, page and paragraph stay null: the passages carry none, and I do not invent them.
- Retrieval is local Okapi BM25 over the passages, with no embedding model and no network access.

### 2.4 The grammar keeps citations honest
- **Problem:** on simple database questions the model invented a passage citation on a query result
  (`{"evidence_id": "EV-0002", "passage_id": "1"}`).
- **Decision:** while no knowledge passage has been retrieved, the grammar allows only an empty `source_citations`.
  Event-ID arguments must match `^EV-[0-9]{4}$` (the model had passed flow IDs as event IDs).
- **Limit:** once passages exist, the grammar does not restrict a citation to a real event/passage pair; the
  validator checks that afterwards.

### 2.5 An independent validator

| Check | What it verifies |
|---|---|
| Schema | the answer fits its category's schema |
| Tools | every required tool gave a successful result |
| Evidence | every cited event ID is a successful result of this investigation |
| Sources | every passage citation matches a retrieval that returned it |
| Structure | the prediction quoted equals the detector's output; observed behaviour cites `inspect_traffic`; SHAP claims match the TreeSHAP values and also cite the inspection that shows the same value; the decision agrees with the class and severity |

- Validation shows traceability, not truth: `factual_review` is always `not_evaluated`, and the manual audit checks
  whether claims are true.

### 2.6 Room to say "not enough evidence"
- The answer has fields for limitations, missing evidence, uncertainty, conflicting evidence, alternative
  explanations, and the decision `insufficient_evidence`. The model is never forced to a benign or attack verdict.

---

## 3. Decisions during development

### 3.1 A prompt without examples
- **Problem:** the old prompt's worked examples were copied literally; one question queried `1=1` because an
  example did.
- **Decision:** a new prompt (`prompt_experiment.txt`) with explicit planning, no examples, "do not conclude without
  clear evidence", every column and coded value explained, one line per tool on what it does, and a "how the system
  works" section (event IDs, the scratchpad, reading a tool's guide before first use).
- **My constraint:** the prompt does not tell the model when to use each tool; it has to work that out. The two
  exceptions came later and are requirements, not instructions on when: which tools make an investigation complete
  (section 4.3), and that a decision must be justified against the knowledge base (section 4.4).

### 3.2 A tool guide is instructions, not a result
- **Experiment:** the grammar offered a tool only after its guide was read.
- **What happened:** the model treated the guide as a result: "The first step was to use the query_flows tool… The
  result shows…", and it invented "12 flows". The forced guide contradicted its plan, the brief ("findings: up to 5")
  arrived with the guide, and the guide was listed among the tools.
- **Decision:** guides are optional again; a guide observation says "Instructions only: X has not run, and no flows
  were read"; the brief is never sent with a guide.

### 3.3 Loop safeguards
- After 2 identical calls the next reply may only be an answer (the model once called `tool_guide` 10 times).
- An offset past the last match is an error that names how many flows match; zero matches return a hint that coded
  columns hold quoted text (one run wrote `proto = 1 AND conn_state = 5` and kept paging an empty result).
- `default_limit` is 10, the tool's maximum (at 50, every query without a limit failed).
- A forced fallback answer states why it stopped.

### 3.4 Counting with `total_matching`
- **Problem:** "How many flows use TCP?" was answered "10 flows" when 10,350 matched: the model read `saved`.
- **Decision:** a query observation starts with a sentence: "N flows in the whole table match this condition
  (total_matching). This page (offset 0) saved K of them, listed in flow_ids."
- **Result:** "There are 10,350 flows using the TCP protocol."

### 3.5 Errors say how to fix them
- **Problem:** the model wrote `where "*"`, then `"WHERE 1=1"` twice; the raw SQLite error gave no fix.
- **Decision:** every SQL error adds "where takes only the condition that comes after WHERE: no SELECT, no WHERE
  keyword, no '*'".
- **Later (dev check 4):** the model wrote `flow_id=case-000003` three times; SQLite read it as a subtraction. An
  error on a text column compared with a bare word now adds "flow_id is text: write flow_id = 'case-000003'". In dev
  check 5 the model fixed its query on the next try.

### 3.6 Facts about a tool are not examples
- **Problem:** with only the error help, the model decided "query_flows is not designed to count rows". Removing
  the examples had also removed three facts about the tool.
- **Decision:** the query_flows line states that the tool runs `SELECT ... FROM flows WHERE <your condition>`, that
  an always-true condition (`1 = 1`) matches every flow, and that `total_matching` is the count.
- **Result:** the three counting and listing questions were answered correctly (13,104; 10,350; the five right IDs).
- **Lesson:** a prompt without examples still needs the tool's semantics.

### 3.7 The model cannot choose the category reliably
- **Problem:** "Investigate flow case-000002 and explain its prediction…" was labelled `flow_query` twice, so it
  was answered with no verdict and no knowledge search, and still passed as complete.
- **Probe:** the probability the model gives each category where it writes `query_category`:

| Question | Top category (probability) |
|---|---|
| Investigate case-000002 and explain its prediction (category after the plan) | flow_query ≈100% |
| the same, category as the first field | flow_query ≈100% |
| "Is flow case-000002 benign or an attack?" | flow_query ≈100% |
| a SYN flood knowledge question | flow_query ≈100% |
| an O-RAN knowledge question | security_knowledge ≈100% (correct) |

- Renaming `flow_query` to `count_or_find` moved some questions (full_investigation 54%, traffic_comparison 82%),
  but "Is flow case-000002 benign or an attack?" still gave count_or_find 72%. The word "flow" pulls the choice, and
  the 1.7B model does not choose categories reliably in any case.
- **Decision:** the evaluation passes `--category full_investigation`, since every evaluation request is the same
  kind; the model still chooses its own tools, their order and arguments. Free questions keep the model's choice,
  and its errors are a stated limitation.

### 3.8 Context compaction (my proposal)
- **Decision:** when the context passes 75% (6,144 of 8,192 tokens) and a new result has arrived, one model call
  writes notes that must cite real event IDs; the conversation is replaced by the question, the brief, the notes and
  the last message the model still has to act on. The full results stay in the scratchpad.
- **Role:** a safety feature for long investigations, not the Part 4.2 improvement. A nearly full context is
  compacted first; an answer is forced only if it is still full. Real compactions roughly halved the context
  (about 6,400 to 2,900 tokens).

### 3.9 Resources
- **Prompt cache:** the system prompt is evaluated once per process and its KV state reused for later questions
  (33–41 s to evaluate it in the final runs, then about 10 ms for each later question). This is my Part 4.2 switch (section 4.2).
- **Short observations:** a query returns the count and IDs, TreeSHAP the strongest grouped features, a retrieval at
  most 3 passages; full results stay in the scratchpad.
- **Reply budget:** a reply's length is capped by the context actually left, keeping room for the final answer; the
  last call's grammar allows only an answer.
- **Monitoring:** time per event, prompt preparation, model and tool calls, tokens, context use, CPU, memory,
  temperature, and energy (RAPL measured with sudo, else CodeCarbon's estimate, labelled modelled). The model hash,
  input hashes, settings and library versions are recorded with each run.
- **Where the time goes:** in every run the model's writing dominates (about 4 tokens a second); the tools take
  milliseconds. In one early failure, 19 database calls took 0.045 s of a 371.8 s investigation.

### 3.10 Early observations with the old prompt
- A count question before and after adding planning: 110.3 s → 74.7 s, 6 → 2 model calls, 7,856 → 2,419 input
  tokens, and the count became correct (13,104). Several things changed at once, so this is descriptive only.
- A four-question session: 3 of 4 completed; the failure (listing rejected connections) chose the wrong category,
  used numeric codes for text columns, kept paging an empty result, and tried to invent a detector result at the
  end; the validator refused it. Those failures led to sections 3.3 and 1.6.

---

## 4. Evaluation

### 4.1 Design
- **Cases:** 20 held-out cases from the test pool: benign (typical, attack-like, hard) and each attack class
  (typical and hard), plus one port-6969 FTP case whose label disagrees with its behaviour. Hard means misclassified
  by the detector, else the smallest gap between the top two scores. Details in
  [evaluation-cases.md](../evaluation-cases.md).
- **Blinding:** the selection script writes labels only to `artifacts/evaluator/`; the questions file is label-free
  and shuffled. The running system never sees labels; scoring reads them only after the runs.
- **Scoring:** incomplete means one or more validation checks failed, not that the decision is wrong. Verified
  (strict) accuracy and macro F1 count a decision only if the investigation is completed; `insufficient_evidence`
  and incomplete investigations do not count. After answers became final (4.4), most answers fail a check even when
  the decision is right, so I also report decision accuracy: the same measures on the decision the agent stated,
  whatever its status, labelled as such. Abstention and coverage are reported beside them.
- **Diagnostic:** one port-scan case is rerun with `--diagnostic no-knowledge`, so `retrieve_knowledge` returns no
  passages. It is labelled in the report and in `investigation.json`.
- **Runs:** one case at a time, no batch runner.

### 4.2 The Part 4.2 pair: the cached system prompt
- **Decision:** baseline = each investigation in a fresh process (`run.sh investigate`), so the system prompt is
  evaluated every time; improved = all investigations in one process (`run.sh chat`), so it is evaluated once and
  reused. Same commit, cases, settings and hardware: one switch, reproducible from one commit.
- **Scope:** the improved configuration runs all 20 cases; for time, the baseline runs the first 3 questions, and
  the comparison uses those 3 cases from both. Each investigation is capped at 900 s.
- **Expectation:** a small saving, about 1 minute per case (the prompt's evaluation time), and no change in quality.
  The bigger cost is the model writing its answer, which this switch does not touch.

### 4.3 Run 1: the model answered too early
- **Run 1** (commit 87ffc38; `runs/eval-run1-*`): I stopped it after 11 of 20 cases; only 1 was completed. From the
  traces (not the labels):
  1. In all 11 cases the model answered before every required tool had run, usually without
     `retrieve_knowledge`: the brief never said which tools were required.
  2. It read "Missing tools: retrieve_knowledge" as "not available" and wrote "No additional evidence from
     retrieve_knowledge is available".
  3. Each turned-back answer stayed in the conversation (700–1,200 tokens), and the model copied it, up to 9 times.
  4. Compaction never ran in those loops: the gap between 75% and "nearly full, answer now" was narrower than one
     answer, and a forced answer blocked compaction.
  5. Re-running a tool it already had counted as a repeat, and two repeats forced an answer that could only fail.
  - 78% of the time (8,608 of 11,052 s) went into answers that were turned back.
- **What I changed:** the brief names the tools a complete investigation needs (not when to use them); a turned-back
  answer was no longer sent back, only what was wrong and how to fix it; one retry; compaction before a forced
  answer; and two prompt examples of what to do when an answer is not accepted.
- **Disclosure:** I made these changes after reading run 1's traces on evaluation cases (traces only, no labels).
  Run 1 is reported as the first evaluation run and what it taught, not as the Part 4.2 comparison.

### 4.4 Run 2: answers become final
- **Run 2** (commit dd1cf3a; `runs/eval-run2-*`): I stopped it after 6 finished cases: all `incomplete`, 46% of the
  time (1,230 of 2,692 s) in answers that were turned back. In 3 cases the model answered before searching the
  knowledge base; in 3 every search ("SHAP", "model prediction", "SSL") matched no passage, and the message then said
  "call retrieve_knowledge next" without saying the search had found nothing. Those 3 ended `insufficient_evidence`.
- **Decision:** answers are not turned back. The model's first answer is final; the validator checks it, and the
  report says whether the investigation is complete and what failed. The assignment allows "retry or declare the
  investigation incomplete" (Part 2), and its validation step checks traceability (Part 3). Coaching the answer cost
  most of the time in runs 1 and 2 and made no case valid, so I removed it with its messages, the retry count and
  the two prompt examples. Only a reply that is not a usable JSON action is still sent back.
- **Prompt:** two rules, stated plainly: 8, the answer is final; 9, every benign or attack decision is justified
  against the knowledge base, so call `retrieve_knowledge` before answering and cite its passages, above all for an
  attack; the collection holds security sources, not material on the detector or SHAP, so search for the predicted
  attack and the behaviour seen, and search again with other words if nothing comes back.

### 4.5 Dev checks 4 and 5: telling the model what is still needed
- **Dev check 4** (development cases 000005 and 000003): rule 9 alone did not work. One case answered right after
  `explain_prediction`; the other repeated an unquoted query, was forced to answer, and stated benign / syn_flood
  with no evidence (kept, marked unverified, `incomplete`).
- **Decision:** after every result, just before the budget line, the model reads "Still needed for a complete
  investigation: …" (with "(no passage found yet)" after an empty search), or "Every required tool has given a
  result." It is information at the moment the model decides, not a rejected answer. With it came the quoting hint
  of section 3.5.
- **Dev check 5:** both cases used all five tools, the first time without any turned-back answer, and the benign
  decision was right. Neither answer passed validation (claims citing the wrong results), and both named suspected
  class syn_flood, including the FTP case whose own `model_prediction` said ftp_bruteforce. That is the model's
  weakness, and I report it rather than hide it.

### 4.6 The evaluation database
- `system_db/flows.sqlite` stores its build time, so its file hash changes on every build (run 1: `66f61d50…`). The
  export code and inputs are unchanged since run 1, and two fresh builds differ only in that row; the flows without
  it hash to `9259ee1f…` (sha256 of the SQL dump without the `meta` rows).

### 4.7 What the report compares
- Runs 1, 2 and the final run on the same cases and hardware: time per case, share of time in turned-back answers,
  required tools used and decisions right (`docs/final-report/figures/results_runs.png`). The Part 4.2 pair on its
  3 cases: time, tokens, calls, peak memory and energy (`results_cache.png`).

### 4.8 The final run (commit 698347f)
- **Improved run:** all 20 cases finished, 407 s per case on average (2.2 h). The stated decision was right in 16 of 20
  (80%); every typical and attack-like case was right, and all four errors are hard cases. 17 of 20 used every
  required tool; none passed every validation check, mostly because the SHAP entries did not also cite the inspection
  showing the same value (17 of 20). Incomplete is a validation result, not a wrong decision.
- **On the 6 cases runs 1 and 2 also finished:** mean time 940 → 454 → 297 s; required tools used 1 → 3 → 6 of 6;
  decisions right 0 → 2 → 6 of 6. Making answers final and naming the tools still needed did what I intended.
- **Baseline against improved, the same 3 cases:** 335 → 310 s per case (−7.5%), prompt preparation 38.4 → 11.1 s
  (33 s once, then 0), energy 8.47 → 7.80 kJ (−7.8%), the same tokens, calls and memory. The answers were word-for-word
  identical (seed 42): the cache changes the cost, not the result.
- **Diagnostic (no passages):** the agent cited no passage, stated that no security knowledge was found, raised its
  uncertainty from low to medium and kept the port-scan decision.
- **Audit:** my rules (R1–R4 in `src/evaluation/audit_sheet.py`) find 38 of 150 claims unsupported (25%), 28 of them
  justifications without an on-topic passage. I reviewed and approved the sheet (`results/evaluation/audit-sheet.md`).
- **Measurement notes:** I ran the test suite during improved cases 1 and 2, and the screen recorder ran during
  baseline case 1 (19 s of CPU in 6 minutes).
- **What I could not finish:** no investigation passes every validation check, and the Part 4.2 baseline is already
  optimised: I improved the system along the way without freezing an early version, so the comparison measures only
  the prompt cache. The plans for both are in the report's section 6.

---

## 5. Considered, reverted and future work

| Idea | Status |
|---|---|
| Specialised tools, independent validator, scratchpad, TreeSHAP | kept |
| Model-chosen categories | kept for free questions; fixed for the evaluation (3.7) |
| Prompt cache, reply budget, monitoring | kept |
| Empty `source_citations` before any retrieval | kept |
| Repeat guard, offset errors, zero-match hint | kept (3.3) |
| Context compaction | built (3.8) |
| Turning answers back with what to fix | tried in runs 1 and 2, removed (4.4) |
| Sandboxed code execution | considered, not built (1.8) |
| Rule-based category routing, extra SQL type restrictions, duplicate-finding removal | tried, reverted |
| Grammar limited to real event/passage pairs | future work |
| Checking that a claim is entailed by its evidence | future work: the manual audit does it by hand |
| Better reasoning: Qwen3-4B, a separate thinking call, lower temperature, IDs filled by the harness, a shorter answer | future work |

---

## 6. What I learned
- **The harness gives the reliability, not the model.** The 1.7B model reads results well, but it mislabels
  questions (3.7), drops facts it was not told (3.6), answers before it has the evidence (4.3), and cites the wrong
  results. The grammar, the guards, the fixed category and the validator carry the guarantees.
- **Structural validity is not correctness.** "10 flows" and a verdict-less investigation both passed validation
  once. That is why the manual audit and the unsupported-claim rate exist.
- **Coaching the answer did not pay.** Runs 1 and 2 spent 78% and 46% of their time on turned-back answers, and no
  case became valid. Information before the decision (what is still needed) worked better than criticism after it.
- **Writing the answer is the cost.** A structured answer takes about 2–3 minutes on this CPU; tools take
  milliseconds.
- **Single runs at temperature 0.7 are noisy.** The same question took 78 s in one run and 134 s in another with the
  same two calls, so timings are reported as single runs.
