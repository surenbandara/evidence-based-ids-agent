# An Energy-Efficient Local Agent for Evidence-Based Network Intrusion Investigation

*Every scientific statement carries a citation; the references are at the end. I used Claude and ChatGPT as coding
assistants to develop the code base and prepare this report; neither is part of the submitted system, which runs only
the local open-weight model.*

## 1. Introduction

**The problem.** An intrusion detector gives a class and a score. An analyst also needs to know why it decided,
whether the traffic supports the decision, which attack mechanism it matches and what to do. A language-model agent
can gather that evidence with tools (Yao et al., 2023), but its explanation can sound convincing without reflecting
what happened: plausibility is not faithfulness (Jacovi & Goldberg, 2020). In security, an unsupported conclusion is
worse than none.

**The objective:** an agent that runs entirely on a laptop CPU with an open-weight model, investigates one network
flow with real tools, cites the tool result behind every claim (checked by a deterministic validator), and reports
its resource and energy cost, with one change that reduces that cost.

**Data and classes.** The Zeek flow records of NetsLab-5GORAN-IDD (Abed Zadeh et al., 2025), not its packets or radio
telemetry (why: Appendix N): benign traffic and three attacks, SYN flood (MITRE ATT&CK T1499.001), TCP port scan (T1046) and FTP password guessing (T1110.001) (why these: Appendix O).

## 2. Scientific background
**The O-RAN testbed.** O-RAN splits a 5G base station into radio, distributed and central units (O-RU, O-DU, O-CU).
In the NetsLab testbed, user devices, one of them malicious, reach services on an edge server through these units and
the 5G core; packets captured at the O-CU were turned into Zeek flow records: 1,723,817 flows, about 90% of them
attacks (Abed Zadeh et al., 2025).

**Attack mechanisms.**
- **SYN flood:** many TCP connection requests whose handshake is never completed; each holds server state for a
  half-open connection until resources run out (RFC 4987; MITRE T1499.001).
- **Port scan:** probes to many ports; a SYN answered by a reset marks a closed port (Nmap Reference Guide; RFC 9293),
  which Zeek records as the state `REJ` (Zeek conn.log documentation).
- **FTP password guessing:** repeated USER/PASS logins on the FTP control connection, port 21 (RFC 959; MITRE
  T1110.001).

**Methods.** A random forest averages many decorrelated decision trees (Breiman, 2001). SHAP attributes a prediction
to the features with Shapley values, the only additive attributions with local accuracy, missingness and consistency
(Lundberg & Lee, 2017); TreeSHAP computes them exactly for tree ensembles, and they explain the model, not the cause in
the world (Lundberg et al., 2020). ReAct interleaves reasoning with tool actions so that observations ground the next
step (Yao et al., 2023); my agent follows that loop.

**Judging justifications.** Jacovi and Goldberg (2020) separate plausibility (how convincing an explanation is) from
faithfulness (how accurately it reflects the reasoning), and ask that faithfulness be measured automatically and
graded. I therefore judge three things apart: traceability (the validator), faithfulness (automatic measures, Section
3.7) and support (an audit of the claims, which measures support, not faithfulness).

## 3. Methodology

### 3.1 Data preparation and detector
An audit of the data found three problems, and I fixed each: HTTP and file records were cross-joined onto connections
(collapsed to one row per connection); the same connection was recorded at up to three capture points (split by
connection group); and duplicates were extensive (each feature vector and class kept once across the splits). The
authors' code oversamples with SMOTE before the split (NetsLab-Demo, 2025); I use class-balanced weights instead. The
detector is a 100-tree random forest (Breiman, 2001) on 75 features without IP addresses or ports; why a forest:
Appendix M.

### 3.2 Agent harness
**Figure 1** shows the architecture.

![Figure 1: architecture](figures/architecture.png)

- **Model:** Qwen3-1.7B, 8-bit GGUF (Qwen Team, 2025), run by llama-cpp-python on 6 CPU threads; context 8,192 tokens,
  temperature 0.7, seed 42; why this model: Appendix M.
- **Replies:** one JSON object per reply, constrained by a grammar: `reasoning`, `plan`, the action and its arguments.
- **System prompt:** explains event IDs, the scratchpad of results, every database column and coded value, and what
  each tool does; "if no result shows something, do not state it". It has no examples and does not say when to use a
  tool. After evaluation run 2, I added two rules: the answer is final, and every decision is justified against the
  knowledge base.
- **Category:** fixed to `full_investigation` for the evaluation, because the 1.7B model could not choose categories
  reliably (Section 5). A brief names the case, the answer's fields and the five tools that must succeed for a
  complete investigation.
- **Limits:** 20 model calls and 900 s; two identical calls force an answer. At 75% context use the conversation is
  compacted into notes that must cite real event IDs, with a checkpoint of every result's key numbers written by Python.

### 3.3 Tools
| Tool | What it does |
|---|---|
| `query_flows` | A SQL condition over a read-only, label-free flow table. An authoriser allows reading `flows` only. Returns the match count and saves up to 10 flows in the scratchpad. |
| `inspect_traffic` | Every column of the saved flows, with Zeek states and history in words. Compares each value with the benign training reference: percentile bands, and values seen in under 1% of benign flows. |
| `run_detector` | The random forest's four class scores for the saved flows |
| `explain_prediction` | TreeSHAP for the predicted class (Lundberg et al., 2020). The 75 features are grouped back into 20 table columns by summing their SHAP values. |
| `retrieve_knowledge` | BM25 over 34 verbatim passages from MITRE ATT&CK, IETF RFCs 791, 959, 4987 and 9293, the Nmap Reference Guide and the Zeek documentation. Four ATT&CK techniques are distractors. |
| `read_scratchpad`, `tool_guide` | Reading saved results back; a tool's input and output description |

### 3.4 Evidence trace
Every model and tool call is a trace event with an ID (`EV-NNNN`), its arguments, status, duration, tokens, full result
and the text sent to the model. A session record stores the settings, the hashes of the prompt, database, knowledge
base and model, and the git commit; `run.sh replay` reruns a session and reports any difference.

### 3.5 Structured assessment and validation
**The answer:** the model prediction, observed behaviour, TreeSHAP evidence, a scientific justification citing
passages, conflicting evidence and alternatives, the decision (benign, attack or `insufficient_evidence`), class,
severity, uncertainty and a recommended response.

**The validator** checks the schema; that all five tools succeeded; that every evidence ID and passage citation
resolves to a result of this investigation; and that quoted predictions and SHAP values equal the tool outputs, with
the inspection that shows the same value cited too.

**When an answer fails,** I declare the investigation incomplete instead of retrying, as Part 2 allows: the first
answer is final, kept and marked unverified, and the report lists what failed. After every result the model is told
which required tools are still needed. Only a reply that is not a usable JSON action is sent back. Validation shows
traceability, not truth.

### 3.6 Evaluation design
- **Cases:** 20 held-out cases from the test pool, picked by a seeded script: 8 benign (5 typical, 2 that look like
  attacks, 1 hard), per attack 3 typical and 1 hard, and one port-6969 FTP case whose label disagrees with its
  behaviour. Hard means a detector error, else the smallest gap between the top two scores. The agent gets only "Investigate
  flow X. Is it benign or an attack? Justify your decision with evidence and recommend a response."
- **Metrics:**
  - **Decision right:** how often the stated decision (benign, or the attack class) matches the label, with a 95%
    Wilson interval, macro F1 and false alarms on benign flows.
  - **Verified:** the same, counting only investigations that passed every check. Incomplete is a validation result,
    not a wrong answer: a check failed (a required tool, a citation, a passage), and the decision is kept, unverified.
  - Tool completion, evidence resolution and the unsupported-claim rate.
- **Diagnostic:** one port-scan case rerun with `retrieve_knowledge` returning no passages.

### 3.7 Faithfulness and support
- **F1, answer to evidence:** the validator's result on the final answer.
- **F2, reasoning to action:** whether a reply's plan and reasoning name the action it then takes (keywords).
- **F3, explanation to detector:** TreeSHAP's local accuracy (Lundberg et al., 2020), and comprehensiveness: the score
  drop when the top-k SHAP columns are replaced by benign reference values, against k random columns (DeYoung et al.,
  2020, as discussed by Jacovi & Goldberg, 2020).
- **Support (my audit rules).** I check every claim of the 20 investigations with four rules: R1, a number or value
  is not in the result it cites; R2, a prediction or SHAP entry differs from the tool's output; R3, it cites a missing
  or failed call; R4, a justification has no passage on the decision's topic (by source: RFC 4987 and ATT&CK T1498/
  T1499 for SYN flood, Nmap and T1046/T1595 for port scans, RFC 959 and T1110 for FTP; TCP, IP and Zeek fit all).
  A script applies them (`src/evaluation/audit_sheet.py`) and I reviewed and approved the sheet. The rules check
  numbers and sources, not whether an interpretation is right. Unsupported-claim rate = unsupported / checked.

### 3.8 Efficiency improvement
- **Baseline:** a new process per investigation, so llama.cpp evaluates the system prompt every time.
- **Improved:** one process; the prompt's key-value cache is evaluated once and restored before each question.
- **Controls:** the same input, settings and evidence rules; only the process boundary differs. The improved
  configuration ran all 20 cases, the baseline the first 3 questions, and I compare them on those 3.
- **Hardware:** Intel Core i7-1355U laptop CPU, no GPU, 32 GB RAM, Ubuntu 22.04 (all versions: Appendix K).
- **Measured per investigation,** from model preparation to the written report: latency, tokens, calls, peak memory
  and energy. CPU energy is read from Intel RAPL as root (CodeCarbon, n.d.); RAM energy is modelled; the display,
  disk, network and model loading are outside the boundary.

## 4. Results

### 4.1 Detector
On the de-duplicated test set (11,601 flows): accuracy 0.9996, macro F1 0.9996, benign false-positive rate 0.0007. A
decision tree, the model the dataset paper reports (Abed Zadeh et al., 2025), reaches 0.9995 with 29 nodes. The strongest feature, client bytes per packet, is fixed by the attack tools: 40
bytes for a bare SYN, 44 for a scan probe with one TCP option (RFC 791; RFC 9293). The detector separates tools more
than behaviours, so its verdict must be checked against the traffic. Training takes 0.97 s, prediction 3.9 ms a flow.

### 4.2 Agent evaluation
**Table 1.** The 20 held-out cases (improved configuration, one run each).

| Measure | Result |
|---|---|
| Decision right | **16 of 20 (80%; 95% interval 58–92%)** |
| Macro F1; false alarms on benign flows | 0.78; 1 of 8 |
| All five required tools used | 17 of 20 |
| Cited evidence IDs that resolve | 98% |
| Unsupported claims (Section 4.4) | 38 of 150 (25%) |
| Passed every validation check (verified) | 0 of 20 |

- **Every typical and attack-like case was decided right; all four errors are hard cases.** Twice the agent followed a
  wrong detector (a benign flow scored SYN flood 0.65; the port-6969 FTP case scored port scan 0.98). Twice it
  overrode an unsure one: it called an attack where the detector said benign 0.52, but named SYN flood, not port
  scan; and it moved away from a correct SYN-flood score of 0.66.
- **Why none is verified.** In 17 of 20 the SHAP entries did not also cite the inspection that shows the same value,
  which the brief asks for; only one case would pass without that rule. Other failures: a passage cited under the
  wrong event ID (8 cases), a justification without a passage (9), a required tool missing (3).

### 4.3 Faithfulness
- **F1, answer to evidence:** Table 1; no answer was turned back.
- **F2, reasoning to action:** the plan named the action the agent then took in 97% of replies, the reasoning in 83%.
- **F3, explanation to detector** (20 flows): local accuracy error at most 1.3 × 10⁻¹³. Erasing the top 1, 3 and 5
  TreeSHAP columns lowered the predicted class's score by 0.32, 0.47 and 0.51, against 0.05, 0.15 and 0.25 for random
  columns: the explanation points to what the detector uses.

### 4.4 Justification audit
I applied my audit rules (Section 3.7) to all 150 claims and approved the result (`results/evaluation/audit-sheet.md`).
- **38 claims (25%) are unsupported:** 28 justifications without an on-topic passage, 9 prediction or SHAP entries
  that differ from the tool, 6 numbers not in the cited result, 3 citations of failed calls.
- **Numbers** were right in 14 of 20 cases, and the SHAP claims agreed with `explain_prediction` in 14. In two cases
  the tool had failed or was skipped, and the answer gave benign-traffic shares from `inspect_traffic` as SHAP values.
- **Passages** supported every justification in only 5 cases. The model searched with words the collection does not
  hold ("SHAP", "model decision-making"), and the passages it got were about other attacks.
- **Alternatives and uncertainty:** no answer gave an alternative explanation. That is acceptable when the detector
  was sure (15 cases, score ≥ 0.9); in 4 of the 5 unsure cases the uncertainty stayed low or none.
- **What the rules miss:** interpretations. Reading the sheet I also found wrong ones, e.g. "OTH is typical of a SYN
  flood", while Zeek's `OTH` means that no SYN was seen (Zeek documentation).

### 4.5 Evidence-removal diagnostic
The same port-scan case (case-001019) with and without passages; in the diagnostic run `retrieve_knowledge` returns
none, and the run is labelled as such.

**Table 2.**

| | With passages (final run) | Without passages (diagnostic) |
|---|---|---|
| Decision | attack, port scan | attack, port scan |
| Passages cited | none (3 justifications, none cites one) | none, and no justification written |
| Uncertainty | low | medium |
| Limitation stated | the training data may not cover all scans | "No relevant security knowledge was found to support the model's classification" |

The agent did not cite evidence it did not have, said what was missing and raised its uncertainty. It kept the
decision, which the detector and the traffic still supported.

### 4.6 Quality and resources: baseline against improved
**Table 3.** Mean per investigation (standard deviation) over the same 3 cases, the same laptop, one run each.

| Measure | Baseline (not cached) | Improved (cached) | Change |
|---|---|---|---|
| Latency (s) | 335 (9) | 310 (24) | −7.5% |
| System prompt preparation (s) | 38.4 (4.4) | 11.1 (33 for the first case, 0 after) | −71% |
| Input / output tokens | 18,857 / 1,572 | the same | 0 |
| Model / tool calls | 6 / 5 | the same | 0 |
| Peak memory (GiB) | 3.07 | 3.08 | +0.3% |
| Energy (kJ; CPU measured, RAM modelled) | 8.47 (0.29) | 7.80 (0.70) | −7.8% |
| Decisions right | 3 of 3 | 3 of 3 | identical answers |

![Figure 2: baseline against improved](figures/results_cache.png)

- **Same quality:** with the same seed the two configurations wrote word-for-word identical answers; caching changes
  the cost, not the result.
- **Where the saving comes from:** the prompt preparation of every case after the first. Over the 20 cases of the
  improved run the prompt was prepared once (33 s) instead of 20 times: about 12 minutes saved, 9% of the 2.2 hours.
- **Measurement notes:** the screen recorder ran during baseline case 1 (19 s of CPU in 6 minutes) and the test suite
  during improved cases 1 and 2.

## 5. Discussion

- **Development showed what the harness must supply.** The model gave the `flow_query` category about 100%
  probability for every question naming a flow, so the harness fixes the category. Removing worked examples also
  removed facts the query tool needs (the model decided it "cannot count"); three facts, without examples, fixed it.
  One reply reasoned "the next step is to retrieve security knowledge" and then answered: the divergence F2 measures.
- **Decisions and their effect.** I changed the system between evaluation runs after reading their traces (not the
  labels). Figure 3 and Table 4 compare the runs on the 6 cases that all three finished; each run differs from the
  previous one in more than one change (`docs/final-report/decisions/design-decisions.md`, Section 4).

![Figure 3: the evaluation runs on the same 6 cases](figures/results_runs.png)

**Table 4.**

| Decision | Why | Effect on the same 6 cases |
|---|---|---|
| Answers are final: the validator reports instead of turning answers back (after run 2) | Run 1 spent 78% of its time on turned-back answers and ended 10 of its 11 finished cases `insufficient_evidence` | mean time 940 → 454 → 297 s; decisions right 0 → 2 → 6 of 6 |
| After every tool result, name the required tools still needed (after a development check) | The model answered before searching the knowledge base | all required tools used 1 → 3 → 6 of 6 |
| Cache the system prompt (Part 4.2) | 38 s to prepare it for every case | 0 s after the first case; −7.8% energy |

- **Incomplete is not wrong, and valid is not correct.** The final run decided 16 of 20 right, yet none passed every
  check; in development an answer that passed validation had read the wrong field ("10 flows" for 10,350).
  Validation checks traceability; correctness needs the audit (Jacovi & Goldberg, 2020).
- **The model keeps the answer format but not the citation rules.** It never cited the inspection beside a SHAP value
  and often cited a passage under the wrong event ID. Here the model followed what the grammar enforces, not every
  instruction in the prompt.
- **Retrieval depends on the model's search words.** One search per case, often with words about the detector, not the
  attack, returned passages on other topics: 28 of the 38 unsupported claims are justifications without an on-topic
  passage.
- **Length limits cut answers.** 9 of 20 recommendations hit the 200-character limit mid-sentence, and one ended in a
  Chinese word ("流量", traffic).

**Limitations.**
- **The detector:** tool artefacts, one flow at a time, no timestamps or identities, uncalibrated scores.
- **The knowledge base** has no O-RAN material.
- **One seed:** each case ran once at temperature 0.7 with seed 42; another seed can give another answer.
- **F2** is a keyword heuristic.
- **The audit:** my rules check numbers and sources, not interpretations, and I am the only auditor.
- **The comparison:** 3 cases and one run each, against a baseline that was already optimised (Section 6).
- **Reused cases:** I read traces of evaluation runs 1 and 2 (not labels) before changing the system, so the final run
  is not fully independent of these cases.

## 6. Current status, future work and conclusion
**Current status.** The agent runs end to end on a laptop CPU: five tools, a trace of every step, a validator, replay
and hardware measurement. On 20 held-out cases its decision was right 16 times. Two things are not where I wanted them:
- **Validation:** I did not manage to make investigations pass every check; all 20 are reported incomplete.
- **The baseline:** I optimised the system along the way (short observations, the scratchpad, compaction, prompt
  changes) without freezing an early version as a baseline. The Part 4.2 baseline therefore already has all of these,
  and the comparison measures only the last change, the prompt cache. The early versions remain in the git history.

**Future work I planned but did not have time for.**
- Let the harness add the evidence IDs the rules require (the inspection beside a SHAP value, the retrieval beside a
  passage) or enforce them in the grammar, and raise the text limits, so that answers can pass validation.
- Search the knowledge base with the detector's class and the observed behaviour, not the model's own words, and add
  O-RAN material.
- Require alternatives and a higher uncertainty when the detector's top score is below 0.9.
- Rerun an early version from the git history under the Part 4.2 protocol, on more cases and seeds, for a full
  before-and-after comparison; try a larger model; have a second person audit the interpretations.

**Conclusion.** A 1.7B model on a CPU can read the evidence well enough to decide 16 of 20 cases right, every error
on a hard case, but it does not follow the citation rules; the validator reports this instead of hiding it. Caching
the system prompt cut its preparation by 71% and the energy by 8% per case, with identical answers.

## References
- Abed Zadeh, F., Civciss, A., Ravihansa, V., Sandeepa, C., Liyanage, M. (2025). Descriptor: 5G Open Radio Access
  Network Multi-Modal Intrusion Detection Dataset (NetsLab-5GORAN-IDD). *IEEE Data Descriptions*, 2, 348–357.
  doi:10.1109/IEEEDATA.2025.3614167. Dataset: doi:10.34740/kaggle/ds/7416931.
- Breiman, L. (2001). Random Forests. *Machine Learning*, 45(1), 5–32.
- CodeCarbon (n.d.). Methodology. <https://mlco2.github.io/codecarbon/methodology.html>
- DeYoung, J., Jain, S., Rajani, N. F., Lehman, E., Xiong, C., Socher, R., Wallace, B. C. (2020). ERASER: A Benchmark
  to Evaluate Rationalized NLP Models. *ACL 2020*. (Cited through Jacovi & Goldberg, 2020; not in `papers/`.)
- Jacovi, A., Goldberg, Y. (2020). Towards Faithfully Interpretable NLP Systems: How Should We Define and Evaluate
  Faithfulness? *ACL 2020*, 4198–4205.
- Lundberg, S. M., Lee, S.-I. (2017). A Unified Approach to Interpreting Model Predictions. *NeurIPS 2017*.
- Lundberg, S. M., Erion, G., Chen, H., et al. (2020). From local explanations to global understanding with
  explainable AI for trees. *Nature Machine Intelligence*, 2, 56–67. (Preprint: arXiv:1905.04610, 2019.)
- NetsLab-Demo (2025). Netslab-5G-ORAN-IDD analysis notebooks.
  <https://github.com/NetsLab-Demo/NetsLab-Demo-Netslab-5G-ORAN-IDD>
- MITRE ATT&CK: T1046, T1110.001, T1110.003, T1498.001, T1499.001, T1499.002, T1595.001 (retrieved 2026-12-14).
  <https://attack.mitre.org/>
- Nmap Project (G. Lyon). Nmap Reference Guide: Port Scanning Basics; Port Scanning Techniques.
- Qwen Team (2025). Qwen3 Technical Report. arXiv:2505.09388.
- RFC 791 (Internet Protocol), RFC 959 (FTP), RFC 4987 (TCP SYN Flooding Attacks and Common Mitigations), RFC 9293
  (TCP). IETF.
- Yao, S., Zhao, J., Yu, D., Du, N., Shafran, I., Narasimhan, K., Cao, Y. (2023). ReAct: Synergizing Reasoning and
  Acting in Language Models. *ICLR 2023*.
- Zeek Project. Zeek documentation: base/protocols/conn/main.zeek (conn.log fields).

## Appendices (separate files)
- A. Detector: `docs/final-report/intrusion-model.md`.
- B. Design decisions: `docs/final-report/decisions/`.
- C. Evaluation case plan: `docs/final-report/evaluation-cases.md`.
- D. Capability questions and answer sheet: `docs/final-report/capability-questions.md`.
- E. Sample incident report, its assessment (`response.json`), validation and trace: `docs/final-report/sample/`
  (baseline case 1, the case in the video).
- F. Hardware graphs: the `hardware/` folder of each investigation in `results/evaluation/`; reasoning: each trace.
- G. How to run, in order (each command, when to run it and what it writes: `HOW_TO_RUN.md`, section 0;
  dependency versions: `requirements-lock.txt`).
  1. Once: `./setup.sh` (environment, model, dataset), then `./train_model.sh` (the detector), then `./run.sh test`.
  2. To try the agent: `./generate_dataset.sh dev`, then `./run.sh investigate "Investigate flow case-000002. Is it
     benign or an attack?"`.
  3. For the evaluation: `./generate_dataset.sh eval` and `python -m evaluation.select_cases --seed 42` (20 label-free
     questions and the diagnostic).
  4. The runs: improved, the 20 questions in one `sudo ./run.sh chat --category full_investigation --hw-mon`; baseline,
     the first 3 each in its own `sudo ./run.sh investigate …`; the diagnostic with `--diagnostic no-knowledge`.
  5. After the runs: `python -m evaluation.score` (labels are read only here), `evaluation.audit_sheet` and
     `evaluation.faithfulness`.
  6. Any time: `./run.sh replay <session>.jsonl` reruns a saved investigation and reports any difference.
  - I checked steps 1–3 from a fresh clone of the public repository (the start of the video). The detector, the flow
    tables, the labels and the 21 questions came out byte-identical to mine, and all 408 tests passed. The check found
    two setup bugs, which I fixed: `setup.sh` skipped the model download when the model was named by its exact file
    name, and `requirements.txt` lacked `jsonschema`.
- H. Raw results and resource logs: `results/evaluation/` (baseline, improved, diagnostic, runs 1 and 2, scores,
  audit sheet and `audit.json`).
- I. Demonstration video (4 min 34 s): <https://youtu.be/lGueXl5YQ-k>.
- J. What I read, in order.
  1. The dataset descriptor (Abed Zadeh et al., 2025), to understand the O-RAN testbed and where the flow records come
     from, with the authors' notebooks (NetsLab-Demo, 2025). My notes: `docs/netslab-5goran-idd-architecture.md`.
  2. For the detector: Random Forests (Breiman, 2001), and the model the descriptor uses for its comparison, a
     decision tree (its Table IX), which I measured against the forest.
  3. The SHAP paper (Lundberg & Lee, 2017), then the TreeSHAP paper (Lundberg et al., 2020), for exact explanations of
     the forest.
  4. ReAct (Yao et al., 2023), for the reason-act-observe loop of the agent.
  5. Towards Faithfully Interpretable NLP Systems (Jacovi & Goldberg, 2020), for how to judge the justifications, and
     through it ERASER (DeYoung et al., 2020).
  6. The sources the assignment points to: MITRE ATT&CK (T1046 and related techniques), the RFCs, the Nmap and Zeek
     documentation, and CodeCarbon's methodology.
- K. Environment, model, data and sources.
  - **Machine:** Intel Core i7-1355U (10 cores, 12 threads), 32 GB RAM (31 GiB usable), no GPU; Ubuntu 22.04.5 LTS,
    Linux 6.8.0-149-generic; Python 3.10.12. Each run records its power source and CPU governor in
    `hardware/summary.json`.
  - **Model:** Qwen3-1.7B, file `Qwen3-1.7B-Q8_0.gguf` from <https://huggingface.co/Qwen/Qwen3-1.7B-GGUF> (Apache-2.0;
    Qwen Team, 2025), named in `models.json` and downloaded by `setup.sh`; run locally by llama-cpp-python 0.3.38 on 6
    CPU threads, with no network service.
  - **Libraries:** scikit-learn 1.7.2, shap 0.49.1, numpy 2.2.6, pandas 2.3.3, codecarbon 3.3.3, psutil 7.2.2; every
    version is pinned in `requirements-lock.txt`.
  - **Data:** NetsLab-5GORAN-IDD (Abed Zadeh et al., 2025), <https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd>,
    file `Network_Dataset.db` (1,723,817 flows), SHA-256 `0983276132a7f0a6…` (checked by `setup.sh`), CC BY 4.0.
  - **Knowledge sources:** 34 verbatim passages from MITRE ATT&CK (seven techniques, above), IETF RFCs 791, 959, 4987
    and 9293, the Nmap Reference Guide (two pages) and the Zeek conn.log documentation, retrieved 2026-12-14; each
    source's URL, licence and SHA-256 are in `knowledge/SOURCES.md`.
  - **Code:** MIT licence, <https://github.com/surenbandara/evidence-based-ids-agent>, branch `system` (the default
    branch; `main` is the same commit).
- L. My main decisions, simply. The full record, with the evidence for each, is `docs/final-report/decisions/design-decisions.md`.

| Decision | Why | Effect or evidence |
|---|---|---|
| Benign plus SYN flood, TCP port scan and FTP password guessing | Three different attack stages (impact, discovery, credential access) with different mechanisms | `docs/attack-class-selection.md` |
| One row per connection, split by connection group, duplicates removed, no SMOTE | The data audit found cross-joined rows, the same connection at three capture points, heavy duplication and oversampling before the split | No leakage between the splits (Appendix A) |
| A random forest, measured against a decision tree | Exact TreeSHAP explanations and a cheap CPU model; the dataset paper reports a decision tree | Macro F1 0.9996 against 0.9995 for a 29-node tree |
| Qwen3-1.7B (8-bit) on the CPU | An open-weight model that runs locally on a laptop | About 3 GB of memory; 300–840 s per case |
| Five specialised tools; results saved by event ID | Every claim must point to a real result | 98% of cited evidence IDs resolve |
| Replies as grammar-constrained JSON | A small model must always give a usable action | Only non-JSON replies are sent back |
| A prompt with facts and no examples | Examples were copied; removing them also removed facts the query tool needs | Counting works again with three facts |
| The category fixed by the harness | The model gave `flow_query` about 100% probability for every flow question | All 20 cases run as full investigations |
| Context compaction at 75% | Long investigations outgrew 8,192 tokens | Case 17 was compacted once and still decided right |
| Answers are final; the validator reports | Run 1 spent 78% of its time on turned-back answers | Same 6 cases: 940 → 297 s; decisions right 0 → 6 |
| Name the required tools still needed after each result | The model answered before searching the knowledge base | Required tools used: 1 → 6 of 6 cases |
| Cache the system prompt (the efficiency change) | 38 s to prepare it for every case | −71% preparation, −7.8% energy, identical answers |
| 20 held-out cases with hard ones; labels read only after the runs | A fair test that includes the detector's errors | All 4 wrong decisions are hard cases |
| Report decision accuracy and verified accuracy | Incomplete means a check failed, not a wrong decision | 16 of 20 right; 0 of 20 verified |
| Audit every claim with fixed rules (R1–R4) | Repeatable, and the same for every claim | 38 of 150 claims unsupported |

- M. Why a random forest and Qwen3-1.7B.
  - **The detector, a random forest** (the full argument and numbers: `docs/final-report/intrusion-model.md`,
    sections 6 and 7.3):
    - The assignment suggests a random forest or a small neural network. I measured the forest against the model the
      dataset paper uses, a decision tree (Abed Zadeh et al., 2025). On 11,601 test flows the forest reaches macro F1
      0.9996 with 5 errors, and a 29-node tree 0.9995 with 7. With so little left to gain, a neural network could
      remove at most those 5 errors, at a higher cost. I argued this; I did not train one.
    - I kept the forest rather than the tree because it made fewer errors and fewer false alarms on benign traffic
      (0.0007 against 0.0008); averaging many decorrelated trees makes it less dependent on any single split
      (Breiman, 2001).
    - Exact explanations: TreeSHAP computes exact Shapley values for tree models in polynomial time (Lundberg et al.,
      2020); for a neural network they must be approximated (Lundberg & Lee, 2017). The agent cites these values as
      evidence, so exactness matters.
    - Low cost: it trains in 0.97 s on the laptop CPU (the 8-model grid search in 19 s), the file is 428 KB, and one
      flow is classified in 3.9 ms, without a GPU.
    - Few preprocessing choices: trees need no feature scaling, and class-balanced weights replace SMOTE.
  - **The language model, Qwen3-1.7B at 8 bits (Q8_0)**:
    - The assignment allows only open models with downloadable weights and a documented licence, running locally.
      Qwen3-1.7B has Apache-2.0 weights, and its publishers provide the GGUF file that llama.cpp runs on a CPU.
    - It fits my laptop, which has no GPU. At 1.7 billion parameters, 16-bit weights would take about 3.4 GB; at
      8 bits the file is 1.8 GB, and the whole process peaked at about 3 GB of memory (Table 3).
    - Qwen3 offers a non-thinking mode and is evaluated on agent tasks (Qwen Team, 2025). I use the non-thinking mode,
      because the JSON grammar makes every reply start with `{`; the `reasoning` and `plan` fields take thinking's
      place.
    - The exercise is about energy-efficient investigation: with this model an investigation used about 8 kJ of CPU
      energy (Table 3).
    - What I did not do: I did not compare language models. `models.json` also names Qwen3-4B and LFM2.5-1.2B, and
      `setup.sh` can download them, but I did not run them on the evaluation. A larger model may reason better, at a
      cost in memory and time; trying Qwen3-4B is future work (Section 6).
  - **This over that, at a glance** (measured: I ran it; argued: reasoned, not run):

| Chosen | Over | Why | Basis |
|---|---|---|---|
| Random forest | A single decision tree, the dataset paper's model | 5 errors against 7; benign false alarms 0.0007 against 0.0008 | measured |
| Random forest | A small neural network | At most 5 errors left to remove; SHAP only approximate; higher cost | argued |
| 100 trees, depth 20, at least 5 samples per leaf | The 7 other settings of the grid (100 or 300 trees, depth 20 or unlimited, 1 or 5 per leaf) | Best validation macro F1 (0.9991); on a tie, the smallest model | measured |
| Class-balanced weights | SMOTE oversampling, as in the authors' code | The authors oversample before the split, so synthetic copies reach the test set | from the data audit |
| Qwen3-1.7B at 8 bits | Qwen3-4B at 4 bits (in `models.json`) | 2.4 times the parameters: more memory and slower on a CPU | argued, not run |
| Qwen3-1.7B at 8 bits | LFM2.5-1.2B (in `models.json`) | Not compared | not run |
| 8 bits | 4 bits for the same model | 8 bits already fits in about 3 GB, so I did not need to give up precision | argued |
| Non-thinking mode, with `reasoning` and `plan` fields | Qwen3's thinking mode | Thinking cannot run under the JSON grammar | design constraint |
| A local open-weight model | ChatGPT, Claude or Gemini as the agent | Not allowed by the assignment; the data stays on the machine | assignment rule |

  - **More reading:** the detector, `docs/final-report/intrusion-model.md` (sections 6 and 7) and
    `docs/detector-design.md`; the language model, `docs/final-report/decisions/design-decisions.md` (section 1.2).
- N. Why the flow records, not the packets or the radio telemetry.
  - **The three kinds of data** (Abed Zadeh et al., 2025): packets captured at the O-CU (about 28 million); Zeek flow
    records built from them (1,723,817 flows, published as `Network_Dataset.db`); and radio telemetry that the O-DU
    sends to the near-RT RIC (45,244 records, `Lower_Layer_Data.db`). I used the flow records.
  - **Radio telemetry, not used.** Each class was recorded on different days: benign traffic mostly on 9–15 May 2025, the
    attacks in their own sessions between 25 June and 1 July. Signal measures such as RSRP depend on where the device sat
    that day, and the connection identifier (RNTI) names the session: all brute-force records share one RNTI. A
    model on these records can learn the day or the session instead of the attack (data audit,
    `docs/netslab-5goran-idd-data-audit.md`, section 5). It also has one record per device per second, so it cannot
    point to the connection an analyst investigates.
  - **Packets, not used.** The archive holds them only as raw captures, about 98 GB together with the raw radio logs,
    against 211 MB for the flow table. The three attacks I chose show in how connections behave: half-open connections
    for a SYN flood (RFC 4987), probes that are refused for a port scan (Nmap Reference Guide), repeated logins for
    password guessing (MITRE T1110.001). A flow record summarises a connection; a single packet does not.
  - **Flow records, used.** One record per connection, with the fields that describe these behaviours: Zeek's
    connection state and history (for example `S0` and `REJ`), bytes and packets in each direction, and duration (Zeek
    conn.log documentation). The detector's features, the agent's traffic observations and the knowledge passages
    therefore describe the same fields, and each record is an event the agent can be asked to investigate.
  - **More reading:** `docs/netslab-5goran-idd-data-audit.md` (what is in the archive and the data problems) and
    `docs/netslab-5goran-idd-architecture.md` (the testbed and where each kind of data is captured).
- O. Why these three attacks (more reading: `docs/attack-class-selection.md`).
  - **Three stages of an attack, three mechanisms:** discovery (TCP port scan, T1046), credential access (FTP password
    guessing, T1110.001) and impact (SYN flood, T1499.001). Each investigation can cite a specific technique rather
    than a generic "DoS".
  - **Each uses TCP differently, so each leaves its own trace in a flow record:** the SYN flood, refused or half-open
    attempts at a few service ports (`history` `Sr` 73%, `Sh` 18%); the port scan, single refused probes spread over
    44,294 ports (`REJ` 99.97%); FTP guessing, complete short sessions to port 21 (`SF` 87%, 4.2 s on average); benign
    traffic, long sessions (31.5 s on average). These traces can be explained in plain words and checked against the
    values.
  - **Citable sources for each:** an ATT&CK technique and a protocol reference (RFC 4987, the Nmap Reference Guide,
    RFC 959), which the knowledge base needs.
  - **Built-in hard cases:** a scan probe that hits port 80 or 22 looks like a flood flow, and 1,016 refused FTP
    connections to port 6969 look like scan probes (port scan and FTP share 126 identical feature vectors). The
    evaluation's hard cases come from these.
  - **Enough real, distinct data after cleaning.** The other candidates:

| Not chosen | Why |
|---|---|
| ICMP flood | Zeek merges a flood into very few flows: 17 involve the edge server |
| SQL injection; XSS | 95 and 435 real connections |
| UDP port scan | 38 distinct feature vectors |
| SSH brute force | The same mechanism as FTP guessing, with a quarter of the data (1,826 flows) |
| OS fingerprinting | The same tool as the TCP scan; 1,246 feature vectors shared with it |
| DoS and DDoS as separate classes | They differ only in the number of attackers, which one flow cannot show |

  UDP flood, Slowloris, HTTP login guessing and directory guessing were also possible; I kept one class per attack
  stage.

