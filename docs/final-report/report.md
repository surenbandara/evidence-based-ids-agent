# An Energy-Efficient Local Agent for Evidence-Based Network Intrusion Investigation

*Draft. Sections marked **TO FILL** wait for the final evaluation runs. Every scientific statement carries a citation;
the references are at the end.*

## 1. Introduction

**The problem.** An intrusion detector gives a class and a score. An analyst also needs to know why it decided,
whether the traffic supports the decision, which attack mechanism it matches and what to do. A language-model agent
can gather that evidence with tools (Yao et al., 2023), but its explanation can sound convincing without reflecting
what happened: plausibility is not faithfulness (Jacovi & Goldberg, 2020). In security, an unsupported conclusion is
worse than none.

**The objective:** an agent that runs entirely on a laptop CPU with an open-weight model, investigates one network
flow with real tools, cites the tool result behind every claim (checked by a deterministic validator), and reports
its resource and energy cost, with one change that reduces that cost.

**Data and classes.** The Zeek flow records of NetsLab-5GORAN-IDD (Abed Zadeh et al., 2025): benign traffic and three
attacks, SYN flood (MITRE ATT&CK T1499.001), TCP port scan (T1046) and FTP password guessing (T1110.001).

## 2. Scientific background

**Setting: the O-RAN testbed.** O-RAN splits a 5G base station into a radio unit (O-RU), a distributed unit (O-DU)
and a central unit (O-CU), with RAN intelligent controllers beside them. In the NetsLab testbed, user devices,
one of them malicious, connect through these units to the 5G core. The core's user plane carries all their traffic,
benign or malicious, to an O-Cloud edge server that hosts the attacked services (web, SSH, FTP and open ports).
Packets were captured with Wireshark at the O-CU, and the higher-layer flow records I use (1,723,817 flows, about 90%
of them attacks) were derived from them with Zeek (Abed Zadeh et al., 2025).

**Attack mechanisms.**
- **SYN flood.** A SYN flood sends many TCP connection requests and never completes the handshake. Each one makes the
  server hold state for a half-open connection until its resources are exhausted (RFC 4987; MITRE T1499.001).
- **Port scan.** A port scan sends probes to many ports and reads the replies: a SYN answered by a reset marks a
  closed port (Nmap Reference Guide; RFC 9293). This is the Zeek connection state `REJ` with history `SrR` (Zeek
  conn.log documentation).
- **FTP password guessing.** This repeats USER/PASS logins over the FTP control connection on port 21 (RFC 959;
  MITRE T1110.001).

**Detector.**
- A random forest averages many decorrelated decision trees (Breiman, 2001).

**Explanation method.**
- SHAP attributes a prediction to the input features with Shapley values. They are the only additive attributions
  with local accuracy, missingness and consistency (Lundberg & Lee, 2017).
- TreeSHAP computes them exactly for tree ensembles in polynomial time. The base value plus all attributions equals
  the model's output (Lundberg et al., 2020).
- An attribution explains the *model*, not the real-world cause of the traffic (Lundberg et al., 2020).

**Agent tool use.**
- ReAct interleaves reasoning and actions, so that observations from tools ground the next step and reduce
  hallucinated facts (Yao et al., 2023). My agent follows that loop.

**Criteria for judging justifications.**
- Jacovi and Goldberg (2020) separate two criteria:
  - **plausibility:** how convincing an explanation is to a person;
  - **faithfulness:** how accurately it reflects the actual reasoning process.
- They ask that faithfulness be evaluated without human judgement of the explanation and without gold labels, and be
  graded rather than binary.
- I therefore judge justifications on three separate axes:
  1. **Traceability:** every cited ID resolves to a real result (the validator).
  2. **Faithfulness:** automatic, graded measures computed from the trace and the detector (Section 3.7).
  3. **Support and correctness:** a manual audit, which by these criteria measures plausibility and factual support,
     not faithfulness.

## 3. Methodology

### 3.1 Data preparation and detector
- **Data problems found by an audit, and the fixes:**
  - HTTP and file records were cross-joined onto connections. Rows are collapsed to one per connection.
  - The same connection was recorded at up to three capture points. A split by connection group keeps the copies
    together.
  - Duplicates were extensive. Each (feature vector, class) pair is kept only once across the splits.
  - The authors' code applies SMOTE before the split (NetsLab-Demo, 2025). I use no oversampling and class-balanced
    weights instead.
- **Features:** 75, with no IP addresses, source ports or raw destination ports. They include Zeek's history letters
  and connection states, and bytes per packet.
- **Model:** a 100-tree random forest (Breiman, 2001).
- Details are in `docs/final-report/intrusion-model.md`.

### 3.2 Agent harness
**Figure 1** shows the architecture.

![Figure 1: architecture](figures/architecture.png)

- **Model.** Qwen3-1.7B, quantised to 8 bits (GGUF Q8_0; Qwen Team, 2025), run by llama.cpp through
  llama-cpp-python on 6 CPU threads; context 8,192 tokens, temperature 0.7, seed 42.
- **Replies.** Each reply is one JSON object constrained by a grammar: `reasoning`, `plan` (the steps still to do,
  rewritten after every result), the action and its arguments. Qwen3's "thinking" mode cannot run under the grammar,
  which forces the reply to start with `{`; the `reasoning` and `plan` fields take its place.
- **System prompt** (`prompt_experiment.txt`). It explains event IDs, the scratchpad that keeps every result and the
  tool guides (instructions, not evidence); defines every database column and coded value; says what each tool does
  and "if no result shows something, do not state it". It has no examples and does not say when to use a tool: the
  model plans its own tool use. Two rules were added after evaluation run 2: the answer is final, and every benign or
  attack decision is justified against the knowledge base, which holds security sources (Section 6).
- **Category.** Fixed to `full_investigation` by the harness for the evaluation: a probe of the model's first-reply
  probabilities showed that the 1.7B model cannot choose categories reliably (Section 5). With the first result, a
  brief names the case, the answer's fields and the tools that must each have succeeded for the investigation to be
  complete (not when to use them).
- **Limits.** 20 model calls and 900 s per investigation; the last call may only answer; two identical calls force
  an answer; a result too large for the remaining context is withheld.
- **Compaction.** At 75% context use, one model call writes notes that must cite real event IDs, and the conversation
  is replaced by the question, the notes and a checkpoint in which Python lists the key numbers of every tool result,
  so no result can be invented. The last message still to act on is kept. A nearly full context is compacted
  first; an answer is forced only if it is still full.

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
- Every model call and tool call is a trace event, written by the harness: an ID `EV-NNNN`, its arguments, status,
  duration, tokens, the full result and the exact text sent to the model.
- A session record stores the settings, the SHA-256 of the prompt, guides, database, knowledge base and model, the
  detector's model ID, the git commit and library versions. `run.sh replay` reruns a session with them and reports
  where, if anywhere, the steps or the answer differ.

### 3.5 Structured assessment and validation
**The answer.** The model prediction; observed behaviour; TreeSHAP evidence (the strongest feature, and the strongest
opposite-sign one if any); a scientific justification citing passages; conflicting evidence and alternative
explanations; the decision (benign, attack or `insufficient_evidence`), suspected class, severity, uncertainty and a
recommended response.

**The validator.** A deterministic validator checks:
- the schema;
- that all five tools succeeded on the case;
- that every evidence ID resolves to a successful result of this investigation;
- that every passage citation matches its retrieval;
- structural rules: the quoted prediction and SHAP values equal the tool outputs, and a SHAP claim also cites the
  inspection showing the same value.

**When an answer fails.** The validator is the judge the assignment requires (Part 3), and the model's first
answer is final: it is not turned back. The assignment allows a failed requirement to "retry or declare the
investigation incomplete" (Part 2); I declare it.
- A decision made before every required tool succeeded, or an answer that fails validation, makes the investigation
  `incomplete`. The answer is kept for the audit, marked unverified, and the report lists what failed.
- After every result the model is told which required tools a complete investigation still needs: information
  when it decides, not a rejection. A query error on an unquoted text value says how to quote it.
- Only a reply that is not a usable JSON action is sent back. If a limit forces an answer and the reply is not
  one, the answer is `insufficient_evidence`.
- Runs 1 and 2 turned failing answers back with what to fix. It cost most of their time and no case became valid
  (Section 6), so it was removed.
- Validation shows traceability, not truth: `factual_review` is always `not_evaluated`.

### 3.6 Evaluation design
**Cases.**
- 20 held-out cases from the test pool, never seen during development:
  - 8 benign: 5 typical, 2 that look like attacks, 1 hard;
  - for each attack, 3 typical and 1 hard;
  - 1 FTP case from the port-6969 pool, whose label disagrees with its behaviour.
- A hard case is a detector error if there is one, else the case with the smallest gap between the top two class
  scores.
- Cases are chosen by a seeded script. The agent receives only the case ID and the request: "Investigate flow X. Is
  it benign or an attack? Justify your decision with evidence and recommend a response."

**Metrics.**
- Accuracy with a 95% Wilson interval, macro F1 and the false-positive rate. `insufficient_evidence` and incomplete
  investigations count as wrong (strict).
- Decision accuracy: the same measures on the decision the agent stated, whatever its status. Answers are final, so
  an answer that fails validation keeps its decision, marked unverified; this shows how often that decision was
  right.
- Coverage, abstention and accuracy on decided cases.
- Tool completion and evidence resolution.

**Diagnostic.** One port-scan case is rerun with `retrieve_knowledge` returning no passages, as a labelled
evidence-removal experiment.

### 3.7 Faithfulness and support measures
- **F1, answer to evidence.** The validator's checks on the final answer: the share that passes, and why the others
  fail (missing tools, mismatched values, missing citations). For runs 1 and 2, also the drafts turned back.
- **F2, reasoning to action.** Whether a reply's plan and the forward-looking sentences of its reasoning name the
  action it then takes. This is a graded, automatic, keyword-based measure of whether the stated reasoning reflects
  what the agent did (Jacovi & Goldberg, 2020).
- **F3, explanation to detector.** Tests of the TreeSHAP tool against the detector:
  - **local accuracy:** the base value plus all attributions equals the score (Lundberg et al., 2020);
  - **comprehensiveness:** the score drop when the top-k columns are replaced by benign reference values;
  - **sufficiency:** the drop when all other columns are replaced (DeYoung et al., 2020, as discussed by Jacovi &
    Goldberg, 2020);
  - both are compared with replacing k random columns.
- **Support (manual audit, done by me).** For benign, attack and hard cases, each claim is checked for numerical
  accuracy, agreement with the explanation output, and whether the cited passage supports it. The unsupported-claim
  rate is unsupported claims divided by claims checked.

### 3.8 Efficiency improvement
**The two configurations.**
- **Baseline:** every investigation starts a new process, so llama.cpp evaluates the system prompt each time.
- **Improved:** all investigations run in one process. The system prompt's key-value cache is evaluated once and
  restored before each question, so each question starts from the same state.

**Controls.** The model's input, settings and evidence requirements are identical; only the process boundary
differs. The improved configuration ran all 20 cases. For time, the baseline ran the first 3 questions of the
shuffled, label-free question list, and the comparison uses those same 3 cases from both configurations. Each case ran
once; variation is reported across cases.

**Hardware and conditions.** Intel Core i7-1355U laptop CPU (no GPU used), 32 GB RAM, Ubuntu 22.04; the power
source and CPU governor of each run are recorded in its `hardware/summary.json`. In the improved run the first
investigation evaluates the system prompt (the warm-up) and the others restore it. Neither configuration clears the
operating system's file cache, so after the first run the model file is normally read from memory.

**What is recorded per investigation**, from model preparation to the written report, so tools, retrieval and
validation are inside the boundary: latency; input and output tokens; model and tool calls; peak resident memory; and
energy. CPU energy is read from Intel RAPL (run as root, labelled *measured*; otherwise CodeCarbon's load-based
estimate, labelled *modelled*; CodeCarbon, n.d.). RAM energy is always modelled. RAPL covers the whole CPU package, not only my
process; the display, disk and network are outside the boundary, and so is loading the model file when a process
starts. Setup and detector training are reported separately (Section 4.1).

## 4. Results

### 4.1 Detector
- **Headline:** on the de-duplicated test set (11,601 flows), accuracy 0.9996, macro F1 0.9996, benign false-positive
  rate 0.0007. 5 flows are misclassified.
- **Per class F1:** benign 0.9996, SYN flood 0.9994, port scan 0.9996, FTP 1.0000.
- **A single tree does nearly as well:** a 29-node decision tree reaches macro F1 0.9995.
- **Why:** the strongest feature is client bytes per packet, which is fixed by the attack tools: 40 bytes for a bare
  SYN, 44 for a scan probe with one TCP option (RFC 791; RFC 9293).
- **What this means:** the detector separates tools more than behaviours, so its verdict must be checked against the
  traffic.
- **Cost:** training 0.97 s, model file 428 KB, 3.9 ms per flow on the CPU.

### 4.2 Agent evaluation — **TO FILL**
**Table 1.** Agent decisions on the 20 held-out cases (improved configuration). Undecided cases count as wrong.

| Measure | Value |
|---|---|
| Accuracy (95% Wilson CI) | |
| Macro F1 | |
| False-positive rate (benign called attack) | |
| Coverage (decided cases) | |
| Abstention (`insufficient_evidence`) / incomplete | |
| Accuracy on decided cases | |
| All required tools completed | |
| Cited evidence IDs resolved | |
| Unsupported-claim rate (manual audit) | |

**Table 2.** Confusion matrix (rows: true class; columns: agent decision, including `insufficient_evidence`).

### 4.3 Faithfulness — **TO FILL**
- F1: draft rejection rate and reasons.
- F2: plan and reasoning agreement, with mismatch examples.
- F3: local accuracy error, and comprehensiveness and sufficiency at k = 1, 3, 5 against random.
- Development example, case-000002 (port_scan 0.9932):
  - erasing the top 1, 3 and 5 TreeSHAP columns drops the score by 0.55, 0.83 and 0.94;
  - erasing 1, 3 and 5 random columns drops it by 0.05, 0.38 and 0.50;
  - local accuracy error is 7.5 × 10⁻¹⁴.

### 4.4 Manual audit — **TO FILL** (by me)
Cases audited, claims checked, unsupported claims and their kinds (wrong number, explanation mismatch, passage does
not support).

### 4.5 Evidence-removal diagnostic — **TO FILL**
The same port-scan case with and without passages: decision, uncertainty, what the justification cites, validation.

### 4.6 Quality and resources: baseline against improved — **TO FILL**
**Table 3.** Per investigation, mean (standard deviation) over the same 3 cases.

| Measure | Baseline | Improved | Change |
|---|---|---|---|
| Latency (s) | | | |
| Prompt preparation (s) | | | |
| Input / output tokens | | | |
| Model / tool calls | | | |
| Peak memory (MB) | | | |
| CPU energy (J, measured) | | | |
| RAM energy (J, modelled) | | | |
| Correct decisions (of 5) | | | |

## 5. Discussion — partly **TO FILL**

**The harness supplies the reliability; the 1.7B model supplies the reading.** Single development runs showed the
following.

- **Category choice.**
  - On its first reply, the model gave `flow_query` about 100% probability for every question naming a flow,
    including "Is flow case-000002 benign or an attack?".
  - Renaming `flow_query` moved some questions but not others.
  - The category is therefore fixed by the harness for evaluation.
- **Facts are not examples.**
  - Removing worked examples from the prompt also removed facts about the query tool. Counting all flows then failed:
    the model decided the tool "cannot count".
  - Restoring three facts, without examples, fixed it.
- **Valid is not correct.**
  - An answer reporting "10 flows" when 10,350 matched passed validation: it cited a real result, but read the wrong
    field.
  - Validation checks traceability. Correctness needs the audit, in line with Jacovi and Goldberg (2020).
- **Stated reasoning can diverge from action.**
  - One reply reasoned "the next step is to retrieve security knowledge" and then answered.
  - F2 detects such divergence automatically.
- **The first evaluation run failed on paperwork, not on reading.** 10 of its 11 finished cases ended
  `incomplete`. The model answered before using every required tool (it had not been told they were required), read
  "Missing tools: retrieve_knowledge" as "not available", and copied its own rejected answers, up to 9 times; 78% of
  the time went into answers that were turned back. The changes of Section 3.5 followed. They were made after reading
  those traces (not the labels) on evaluation cases, which I disclose; the run is reproducible from its recorded
  commit.
- **Coaching the answer did not pay.** The second run, with those changes, was stopped after 6 finished cases: all
  `incomplete`, 46% of the time in answers that were turned back. In 3 cases the model answered before searching
  the knowledge base, and in 3 every search ("SHAP", "model prediction") matched no passage, since the collection
  holds security sources. Answers became final (Section 3.5), and the prompt now says that every benign or attack
  decision is justified against the knowledge base and what the knowledge base holds.

**Limitations.**
- **The detector:** tool artefacts, one flow at a time, no timestamps or identities, uncalibrated scores.
- **The knowledge base** has no O-RAN material.
- **Single runs at temperature 0.7** vary between runs.
- **F2** is a keyword heuristic.
- **The audit** is done by one person.

## 6. Conclusion — **TO FILL**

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
- MITRE ATT&CK: T1046, T1110.001, T1499.001 (retrieved 2026-12-14). <https://attack.mitre.org/>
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
- E. Sample incident report, its assessment and trace — **TO FILL**: `docs/final-report/sample/`.
- F. Hardware graphs and reasoning excerpts — **TO FILL**.
- G. How to run: `HOW_TO_RUN.md`; dependency versions: `requirements-lock.txt`.
- H. Raw results and resource logs of both configurations — **TO FILL**: `results/evaluation/`.
- I. Demonstration video script: `docs/final-report/video-script.md`.
- J. What I read. First the dataset descriptor, to understand the O-RAN testbed and where the flow records
  come from (Abed Zadeh et al., 2025), with the authors' notebooks (NetsLab-Demo, 2025). Then the papers behind each
  method: Breiman (2001) for the detector; Lundberg and Lee (2017) and Lundberg et al. (2020) for SHAP and TreeSHAP;
  Yao et al. (2023) for the agent loop; Jacovi and Goldberg (2020) for judging faithfulness. Then the assignment's
  suggested starting points: MITRE ATT&CK T1046 and the related techniques, and CodeCarbon's methodology. Notes on
  the architecture: `docs/netslab-5goran-idd-architecture.md`.
