# Design decisions: corrections and additions (state of 2026-12-20, branch `system`)

This file continues [design-record-chatgpt.md](design-record-chatgpt.md), the earlier record. It does two things:
it corrects statements in that record that the current code no longer matches, and it records the decisions made
since. Each decision says who made it: **user**; **user, on Claude's proposal**; or **Claude** (Claude's own call,
or its analysis). Run IDs are folders under `runs/dev-trials/investigations/` (moved there after development). All runs below used the dev pool (13,104 flows),
Qwen3-1.7B Q8_0 on the CPU, temperature 0.7 and seed 42. Each is a single run, so the results are examples, not
averages.

## 1. Corrections to the earlier record

| Earlier record says | Current code |
|---|---|
| The `thought` field is capped at 150 characters (1.3) | The reply format is configurable (`reply_format`). The active configuration uses `plan`: `reasoning` (no length cap), then `plan` (up to 6 steps of up to 200 characters), then the action. `thought` (150 characters) remains for the old prompt. |
| Python rejection of exhausted pagination offsets was reverted (7) | Re-implemented: an offset past the last match is an error that names how many flows match (`query_tool.py`). |
| Early termination after repeated identical calls was reverted (7) | Implemented as the repeat guard: after 2 duplicate calls the next reply may only be an answer (`agent.py`, `_REPEATS = 2`). |
| Additional SQL categorical type restrictions were reverted (7) | Still not restored. Instead, the prompt lists each text column's values, and a query matching nothing returns a hint that coded columns hold quoted text. |
| Detailed attribute types and examples are in `tool_guide` (2.3, 4.1) | The active prompt (`prompt_experiment.txt`, 1,109 words) holds the full data dictionary. Its guides (`guides_experiment/`) give only inputs and outputs, with no examples. The old prompt (`prompt.txt`, 857 words) and its guides are kept. |
| The category is selected by the LLM (2.1) | It still is for free questions. For the 20 evaluation cases the harness fixes it to `full_investigation` (section 2.10). |
| The brief lists the required tools | Removed: the brief gives the case and the answer fields only, and the model chooses its tools. |
| Section 5 results | These came from the old prompt. The current prompt's results are in section 2. |

## 2. Decisions since the earlier record

### 2.1 Experimental minimal prompt (user)
- **Problem:** the old prompt's worked examples were copied literally. For example, Q03 queried `1=1` because an example did.
- **Decision:** a new prompt with:
  - explicit planning: reasoning, then a plan that is rewritten after each result;
  - no examples;
  - "do not conclude without clear evidence";
  - a full explanation of every database column and coded value;
  - one line per tool on what it does;
  - a "how the system works" section: event IDs, the scratchpad, `read_scratchpad`, reading a tool's guide before first use.
- **Constraint (user):** the prompt does not say when to use each tool; the model works that out itself.

### 2.2 Reply format with reasoning and plan (user, on Claude's proposal)
- **Format:** `reasoning` (no cap), `plan` (array), `query_category` (first reply only), `action`, `args`.
- **Why reasoning has no cap:** in llama.cpp the grammar crashes for any string `maxLength` of 300 or more, so it is either uncapped or at most 200.
- **Thinking mode:** Qwen3's thinking mode cannot run under the JSON grammar, because the grammar forces the reply to start with `{`. A "thinking on versus off" baseline is therefore not possible (Claude).

### 2.3 The tool guide is instructions, not a result (Claude's analysis, user's decision)
- **Experiment:** the grammar offered a tool only after its guide was read (`guide_first`).
- **What went wrong:** the model then treated the guide as a result. It wrote "The first step was to use the query_flows tool… The result shows…" and invented "12 flows".
- **Sources Claude traced:**
  - the grammar forced a guide while the model's plan said query_flows;
  - the reasoning instruction "after a tool result: what the result shows";
  - tool_guide was listed among the tools;
  - the brief, which contains "findings: up to 5", arrived together with the guide.
- **Decision:**
  - `guide_first` is off;
  - a guide observation now reads "Instructions only: X has not run, and no flows were read";
  - guide output headings read "Output, once you call the tool (this guide shows none)";
  - the brief is never sent with a guide.

### 2.4 Grammar and loop safeguards (Claude, approved by the user)
- **Event IDs:** event-ID arguments must match `^EV-[0-9]{4}$`. The model had passed flow IDs where an event ID belongs.
- **Repeat guard:** the model once called `tool_guide` 10 times in a row.
- **Offset past the end:** an error. **Zero matches:** a hint. Q03 had written `proto = 1 AND conn_state = 5` and kept paging an empty result.
- **`default_limit`:** set to 10, the tool's maximum. It had been 50, so every query without a limit failed.
- **Stop reason:** a forced fallback answer now states why it stopped ("Stopped: …").

### 2.5 Counting with total_matching (user, on Claude's proposal)
- **Problem:** Q02 answered "10 flows" when 10,350 matched (`INV-20261220T062842Z-001`). The model read `saved`, not `total_matching`.
- **Decision:** a query observation now starts with a sentence: "N flows in the whole table match this condition (total_matching). This page (offset 0) saved K of them, listed in flow_ids."
- **Result:** "There are 10,350 flows using the TCP protocol." (`INV-20261220T063823Z-001`).

### 2.6 SQL errors say how to fix them (user, on Claude's proposal)
- **Problem:** Q01 wrote `where "*"`, then `"WHERE 1=1"` twice. The raw SQLite error ("near "WHERE": syntax error") gave no fix (`INV-20261220T062640Z-001`).
- **Decision:** every SQL error adds: "where takes only the condition that comes after WHERE: no SELECT, no WHERE keyword, no '*'".

### 2.7 Facts about the tool are not examples (user, on Claude's proposal)
- **Problem:** with the error help alone, Q01 still decided "query_flows is not designed to count rows" and answered that the count cannot be found (`INV-20261220T063633Z-001`). All 4 earlier Q01 runs with the old prompt had used `1=1` and got 13,104.
- **Cause:** removing the examples had also removed three facts about the tool.
- **Decision:** the query_flows line now states:
  - the tool runs `SELECT ... FROM flows WHERE <your condition>`;
  - an always-true condition (`1 = 1`) matches every flow;
  - `total_matching` is the count.
- **Result:** Q01 13,104 ✅, Q02 10,350 ✅, Q03 the five correct IDs ✅ (`INV-20261220T064527Z-001`, `…064738Z-001`, `…064956Z-001`).
- **Lesson for the report:** a "no examples" prompt still needs the tool's semantics.

### 2.8 The model cannot choose the category (Claude's analysis)
- **Problem:** Q16 ("Investigate flow case-000002 and explain its prediction…") was labelled `flow_query` twice, before and after clearer category wording (`INV-20261220T070026Z-001`, `…070921Z-001`).
  - `flow_query` asks for no verdict and needs only `query_flows`.
  - So the model answered without a knowledge search, and the answer still passed as complete.
- **Probe:** Claude measured the probability the model gives each category at the point it writes `query_category`.

| Question | Top category (probability) |
|---|---|
| Q16, category after reasoning and plan | flow_query ≈100% |
| Q16, category as the first field | flow_query ≈100% |
| "Is flow case-000002 benign or an attack?" | flow_query ≈100% |
| Q15 (SYN flood, a knowledge question) | flow_query ≈100% |
| Q14 (O-RAN, a knowledge question) | security_knowledge ≈100% (correct) |

- **Rename test:** with `flow_query` renamed `count_or_find` in the prompt:
  - Q16 gave full_investigation 54%;
  - Q12 gave traffic_comparison 82%;
  - but "Is flow case-000002 benign or an attack?" still gave count_or_find 72%, and Q09 gave it 100%.
- **Reading:** the word "flow" in the name pulls the choice, but the 1.7B model does not choose categories reliably in any case.
- **Decision (user, on Claude's proposal):**
  - the evaluation runs pass `--category full_investigation`. Every evaluation request is the same kind, and the model still chooses its own tools, their order and arguments.
  - Free capability questions keep the model's choice, and its errors are reported as a limitation.

### 2.9 Evaluation design (user, on Claude's proposal)
- **Cases:** 20 slots covering benign (typical, attack-like, hard) and each attack class (typical and hard), plus one port-6969 hard case. Hard means misclassified first, else the smallest margin between the top two scores. See [evaluation-cases.md](../evaluation-cases.md).
- **Blinding:** the selection script writes labels only to `artifacts/evaluator/`. The questions file is label-free and shuffled.
- **Who sees labels:** the running system never sees labels, and Claude did not read the labels or the selection output.
- **Scoring (user):** `insufficient_evidence` and incomplete investigations count as wrong in accuracy and macro F1. Abstention and coverage are reported beside them.
- **Diagnostic:** `--diagnostic no-knowledge` reruns one port-scan case with `retrieve_knowledge` returning no passages. It is labelled in the report and in `investigation.json`.
- **Runs:** no batch runner (user). The cases are run one by one.

### 2.10 Data facts that limit the answers (Claude, verified)
- **No time order:** the flow table has no timestamps, and case IDs are shuffled, so "first", "after" and "during the next five minutes" cannot be answered (Q19).
- **No identities:** there are no IP addresses or payloads, so no attacker can be named (Q20).
- **No O-RAN in the knowledge base:** its 34 passages are MITRE, RFC, Nmap and Zeek, so an O-RAN question (Q14) has no supporting passage.

### 2.11 Rejections say exactly what to change; compaction keeps that message (user, on Claude's proposal)
- **Problem (INV-20261220T073156Z-001, Q16):**
  - a correct answer was turned back with "cite inspection confirming the same observed feature value";
  - the model resent the same answer until its context ran out, ending `insufficient_evidence`.
- **Change:** a rejection now names the fix and the results it may cite, e.g. "add EV-0004 (the inspect_traffic result for case-000002) to model_explanation[0].evidence_ids", followed by a list of citable results.
- **Result (INV-20261220T075118Z-001, Q16):**
  - drafts 1 and 2 were still turned back, and compaction ran between them;
  - the model then read EV-0004 back from the scratchpad, added it, and the third draft passed;
  - decision attack, class port_scan, TreeSHAP values matching the answer sheet;
  - 24 minutes in total.
- **Follow-up (Claude):** that compaction had dropped the rejection along with the conversation. Compaction now keeps the last message the model still has to act on (`test_the_message_the_model_must_still_act_on_survives_compaction`).

### 2.12 First evaluation run stopped; how a turned-back answer is handled (user, on Claude's analysis; replaced by 2.13)
- **Run 1** (session 20261220T082210Z, commit 87ffc38, improved configuration, `--hw-mon` with RAPL): 11 of the 20
  evaluation cases finished before the user stopped it; only 1 was completed. Claude read the traces (not the labels).
  Raw files: `runs/eval-run1-investigations/`, `runs/eval-run1-chat/`.
- **What failed (Claude's analysis):**
  1. The model answered before every required tool had run, usually without `retrieve_knowledge` (all 11 cases):
     the brief never said which tools were required.
  2. It read "Missing tools: retrieve_knowledge" as "not available": its drafts then wrote *"No additional evidence
     from retrieve_knowledge is available"*.
  3. Each rejected draft stayed in the conversation (700–1,200 tokens) and the model copied it, up to 9 times.
  4. Compaction never ran in those loops: the gap between `compact_at` (6,144 tokens) and "nearly full, answer now"
     (6,816) is narrower than one draft, and a forced answer blocked compaction. Where compaction did run (002, 007),
     the drafts were gone and the model called `retrieve_knowledge` at once.
  5. Re-running a tool it already had counted as a repeat, and two repeats forced an answer that could only fail
     (001, 003 stopped after 8 of 20 calls).
  6. A redraft fixed the named error but emptied another section (002).
  - Time: 78% of the 11 cases' time (8,608 of 11,052 s) went into answers that were turned back; tool selection
    took about 90–290 s per case and the tools themselves milliseconds.
- **What the assignment asks of validation (Claude, from the text):** a check of the final answer's traceability
  (required tools completed, every cited evidence ID resolves), reported as two proportions; factual support is the
  manual audit; accuracy comes from the labels. Turning answers back is the harness's own choice, so it is limited and
  reported (F1), and the final validation is always computed on the final answer.
- **Changes (user's decisions):**
  - the brief names the tools an answer needs, once the category is known (not when to use them);
  - a turned-back answer is not sent back: the model sees "Your answer (decision …, suspected class …) was not
    accepted", what was wrong and how to fix it; the trace keeps the whole draft;
  - the missing-tool message says the tools are available and which to call next; a citation error names the event ID
    to add and points to `read_scratchpad`; an empty section says what to fill it with;
  - one retry, reset when a new required tool succeeds; then a missing tool ends the investigation `incomplete`,
    otherwise the model's own answer is kept, marked unverified (`structurally_valid: false`, status `incomplete`);
  - a repeated call no longer forces an answer while the model has been told a required tool is missing;
  - a nearly full context is compacted first; an answer is forced only if it is still full;
  - prompt rule 8: two examples of what to do when an answer is not accepted (the user's request; there are still no
    examples of when to use a tool);
  - F1 recognises the new messages and no longer counts "Results you can cite" as a missing citation.
- **Disclosure for the report:** these changes were made after reading run 1's traces on evaluation cases (no labels
  were read). Run 1 is reported as the first evaluation run and what it taught, reproducible from commit 87ffc38; it
  is not the controlled Part 4.2 comparison.
- **Dev check of the fixed system (development database, 3 cases; `runs/dev-check2-*`, not committed):** all three
  decisions matched the development labels; one answer passed validation.
  - case-000007 (syn_flood): valid, 836 s, 8 model calls; answered early, was told, called retrieve_knowledge, fixed a
    citation error on its next try.
  - case-000005 (benign): correct decision, kept unverified, 1,305 s (run before the 900 s cap and one-retry change).
  - case-000003 (ftp): attack / ftp_bruteforce, kept unverified, 914 s, 9 model calls (the cap is checked before a
    call starts, so the last call can end past 900 s). Its explanation named features absent from the cited TreeSHAP
    result, and a justification cited no passage: the validator caught both.
- **Evaluation database:** `system_db/flows.sqlite` stores its build time (`meta.created_at`), so its file hash changes
  on every build (run 1: `66f61d50…`). The export code and inputs are unchanged since run 1, and two fresh builds
  differ only in that row; the flows without it hash to `9259ee1f…` (sha256 of the SQL dump minus the `meta` rows).

### 2.13 Second evaluation run stopped; answers are final (user, 2026-12-20)
- **Run 2** (commit `dd1cf3a`, the 2.12 system; `runs/eval-run2-*`, not committed) was stopped by the user after 6
  finished cases: all `incomplete`; 1,230 of 2,692 s (46%) in answers that were turned back. In 3 cases the model
  answered before searching the knowledge base; in 3 every search ("SHAP", "model prediction", "SSL") matched no
  passage, and the missing-tool message then said "none yet from: retrieve_knowledge… call retrieve_knowledge next",
  which never said the search had found nothing (Claude's wording in 2.12: a bug). All 3 ended
  `insufficient_evidence`.
- **Decision (user):** do not turn answers back. The model's first answer is final; the validator checks it and the
  report says whether the investigation is complete and what failed. The assignment allows "retry or declare the
  investigation incomplete" (Part 2), and its validation step checks traceability (Part 3). The coaching of 2.12 is
  removed: the missing-tool and fix-hint messages, the retry count, prompt rule 8's two examples, and the repeat
  exception. A reply that is not a usable JSON action is still sent back, since no answer can be built from it.
- **Prompt (user):** two rules, stated directly, without examples: 8, the answer is final; 9, every benign or attack
  decision is justified against the knowledge base, so call `retrieve_knowledge` before answering and cite its
  passages, above all for an attack; the collection holds security sources (MITRE ATT&CK, RFCs, Nmap, Zeek), not
  material on the detector or SHAP, so search for the predicted attack and the observed behaviour, and search again
  with other words if nothing comes back. The brief now says the required tools make an investigation complete,
  not that an answer is accepted.
- **Dev check 4** (development data, `runs/dev-check4-*`): rule 9 alone did not work. Case-000005 answered right after
  `explain_prediction`, without a search. Case-000003 wrote `flow_id=case-000003` (no quotes) three times, SQLite read
  it as a subtraction, the repeat forced an answer, and the model stated benign / syn_flood with no evidence (kept,
  marked unverified, `incomplete`).
- **Two more changes (user, on Claude's proposal):**
  - after every result, before the budget line: "Still needed for a complete investigation: …" (with "(no passage
    found yet)" after an empty search), or "Every required tool has given a result." This is information at the
    moment the model decides, not a turned-back answer;
  - a query error on a text column compared with a bare word adds "flow_id is text: write flow_id = 'case-000003'".
- **Dev check 5** (`runs/dev-check5-*`): both cases used all five tools (the first time without a turned-back
  answer); case-000003 fixed its unquoted query from the hint. Neither answer passed validation (claims citing the
  wrong results), and both named suspected class syn_flood: on the benign case, and on the ftp case whose own
  model_prediction says ftp_bruteforce. The model's weakness, reported, not fixed.
- **Effect to report:** runs 1, 2 and the final run on the same cases and hardware: time per case, share of time in
  turned-back answers, completed and valid answers (report Section 6, from the run files).

## 3. Claude's own view, for the report

- **The harness gives the reliability, not the model.** The 1.7B model reads results well but:
  - mislabels questions (2.8);
  - drops facts it was not told (2.7);
  - does extra work, such as Q03 re-querying and inspecting flows it was only asked to list (395 s instead of about 130 s).
  The deterministic parts carry the guarantees: the grammar, the guards, the validator and the fixed category. The report should say this plainly.
- **Structural validity is not correctness.** Q02's "10 flows" and Q16's verdict-less answer both passed validation. This is the reason for the manual audit and the unsupported-claim rate, and the report should show one of these examples.
- **Single runs at temperature 0.7 are noisy.** Q02 took 78 s in one run and 134 s in another with the same 2 calls. Timing claims need repeated runs, or should be labelled as single runs.
- **Open decisions:**
  1. **Part 4.2 baseline and improved pair — decided (user, 2026-12-20):** the cached system prompt, on versus off: each investigation in a fresh process (`run.sh investigate`, baseline) versus all of them in one process (`run.sh chat`, improved), on the same first 3 evaluation questions, same code and hardware (cut from 5 for time, with a 900 s cap per investigation; user, 2026-12-20). One switch, so the comparison is reproducible from one commit. Run 1 against the fixed system (2.12) is reported separately, as a lesson, not as this comparison.
  2. **Context compaction (the user's proposal).** Its role is to be decided: a safety feature for long investigations, or the Part 4.2 improvement. Q16 used about 3,200 of 8,192 context tokens, so in the evaluation it may never trigger.
  3. **The final prompt.** The evaluation needs one: `prompt_experiment.txt` (active now) or `prompt.txt`.
