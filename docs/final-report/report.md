# An Energy-Efficient Local Agent for Evidence-Based Network Intrusion Investigation

*Draft. Sections marked **TO FILL** wait for the final evaluation runs. Every scientific statement carries a citation;
the references are at the end.*

## 1. Introduction

**The problem.**
- An intrusion detector gives a class and a score, but an analyst also needs to know:
  - why the detector decided as it did;
  - whether the observed traffic supports the decision;
  - which attack mechanism it matches;
  - what to do about it.
- A language-model agent can gather that evidence with tools and write an assessment (Yao et al., 2023). But its
  text explanation can sound convincing without reflecting what actually happened: plausibility is not faithfulness
  (Jacovi & Goldberg, 2020).
- In security, an unsupported conclusion is worse than none.

**The objective:**
- an agent that runs entirely on a laptop CPU with an open-weight model;
- it investigates one network flow with real tools;
- it cites the tool results behind every claim, and a deterministic validator checks those citations;
- it reports its resource and energy cost, alongside one change that reduces that cost.

**Data and classes.**
- The data are the Zeek flow records of NetsLab-5GORAN-IDD (Abed Zadeh et al., 2025).
- The classes are benign traffic and three attacks:
  - SYN flood (MITRE ATT&CK T1499.001);
  - TCP port scan (T1046);
  - FTP password guessing (T1110.001).

## 2. Scientific background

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
- On tabular data of this kind, tree ensembles match or beat deep networks at a far lower cost (Grinsztajn et al.,
  2022; Shwartz-Ziv & Armon, 2022).

**Explanation method.**
- SHAP attributes a prediction to the input features with Shapley values. They are the only additive attributions
  with local accuracy, missingness and consistency (Lundberg & Lee, 2017).
- TreeSHAP computes them exactly for tree ensembles in polynomial time. The base value plus all attributions equals
  the model's output (Lundberg et al., 2020).
- An attribution explains the *model*, not the real-world cause of the traffic (Lundberg et al., 2020).

**Agent tool use.**
- ReAct interleaves reasoning and actions, so that observations from tools ground the next step and reduce
  hallucinated facts (Yao et al., 2023).
- Our agent follows that loop. The model's replies are constrained to a JSON grammar, and every tool result receives
  an event ID that later claims must cite.

**Criteria for judging justifications.**
- Jacovi and Goldberg (2020) separate two criteria:
  - **plausibility:** how convincing an explanation is to a person;
  - **faithfulness:** how accurately it reflects the actual reasoning process.
- They ask that faithfulness be evaluated without human judgement of the explanation and without gold labels, and be
  graded rather than binary.
- We therefore judge justifications on three separate axes:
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
  - The authors' code applies SMOTE before the split. We use no oversampling and class-balanced weights instead.
- **Features:** 75, with no IP addresses, source ports or raw destination ports. They include Zeek's history letters
  and connection states, and bytes per packet.
- **Model:** a 100-tree random forest (Breiman, 2001).
- Details are in `docs/final-report/intrusion-model.md`.

### 3.2 Agent harness
**Figure 1** shows the architecture.

![Figure 1: architecture](figures/architecture.png)

**Model and settings.**
- The agent is Qwen3-1.7B, quantised to 8 bits (GGUF Q8_0; Qwen Team, 2025), run by llama.cpp through
  llama-cpp-python on 6 CPU threads.
- Context is 8,192 tokens, temperature 0.7, seed 42.

**Replies.**
- Each reply is one JSON object constrained by a grammar generated from a JSON schema: `reasoning`, `plan` (the steps
  still to do, rewritten after every result), the action and its arguments.
- The first reply also names a query category.
- Qwen3's "thinking" mode cannot run under the grammar, because the grammar forces the reply to start with `{`. The
  explicit `reasoning` and `plan` fields take its place.

**System prompt** (`prompt_experiment.txt`).
- It explains how the system works:
  - event IDs;
  - a scratchpad that keeps every result;
  - tool guides, which are instructions and not evidence.
- It defines every database column and coded value, and says what each tool does.
- It says when not to conclude: "if no result shows something, do not state it".
- It gives no worked examples and does not prescribe when to use a tool: the model plans its own tool use.

**Category.**
- For the evaluation, the category is fixed to `full_investigation` by the harness. A probe of the model's
  first-reply probabilities showed that the 1.7B model cannot choose categories reliably (Section 6).

**Limits.**
- 20 model calls and 3,000 s per investigation. The last call may only answer.
- Two repeated identical calls force an answer.
- A result too large for the remaining context is withheld and can be paged from the scratchpad.
- **Compaction.** At 75% context use:
  - one extra model call writes notes;
  - each note must cite real event IDs;
  - the conversation is replaced by the question and a checkpoint. In the checkpoint, Python writes the key numbers
    of every tool result, so no result can be invented.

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
- Every model call and tool call becomes a trace event with:
  - an ID `EV-NNNN`;
  - its arguments, status, duration and tokens;
  - the full result;
  - the exact text sent to the model.
- A session record stores:
  - the settings;
  - the SHA-256 of the prompt, guides, database, knowledge base and model;
  - the detector's model ID;
  - the git commit and library versions.
- `run.sh replay` reruns a session with these settings and reports where, if anywhere, the steps or the answer
  differ.

### 3.5 Structured assessment and validation
**The answer.**
- A full investigation answers with:
  - the model prediction;
  - observed behaviour;
  - TreeSHAP evidence: the strongest absolute feature, and the strongest opposite-sign feature if any;
  - a scientific justification citing passages;
  - conflicting evidence and alternative explanations;
  - the decision (benign, attack or `insufficient_evidence`), suspected class, severity, uncertainty, and a
    recommended response.

**The validator.** A deterministic validator checks:
- the schema;
- that all five tools succeeded on the case;
- that every evidence ID resolves to a successful result of this investigation;
- that every passage citation matches its retrieval;
- structural rules: the quoted prediction and SHAP values equal the tool outputs, and a SHAP claim also cites the
  inspection showing the same value.

**When an answer fails.**
- A failing answer is turned back with the exact event IDs to cite.
- If the budget runs out, a deterministic `insufficient_evidence` answer is returned.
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
  investigations count as wrong.
- Coverage, abstention and accuracy on decided cases.
- Tool completion and evidence resolution.

**Diagnostic.** One port-scan case is rerun with `retrieve_knowledge` returning no passages, as a labelled
evidence-removal experiment.

### 3.7 Faithfulness and support measures
- **F1, answer to evidence.** The validator's checks. In addition, the share of answer drafts turned back and why:
  missing tools, mismatched values, missing citations.
- **F2, reasoning to action.** Whether a reply's plan and the forward-looking sentences of its reasoning name the
  action it then takes. This is a graded, automatic, keyword-based measure of whether the stated reasoning reflects
  what the agent did (Jacovi & Goldberg, 2020).
- **F3, explanation to detector.** Tests of the TreeSHAP tool against the detector:
  - **local accuracy:** the base value plus all attributions equals the score (Lundberg et al., 2020);
  - **comprehensiveness:** the score drop when the top-k columns are replaced by benign reference values;
  - **sufficiency:** the drop when all other columns are replaced (DeYoung et al., 2020, as discussed by Jacovi &
    Goldberg, 2020);
  - both are compared with replacing k random columns.
- **Support (manual audit, by the author).** For benign, attack and hard cases, each claim is checked for numerical
  accuracy, agreement with the explanation output, and whether the cited passage supports it. The unsupported-claim
  rate is unsupported claims divided by claims checked.

### 3.8 Efficiency improvement
**The two configurations.**
- **Baseline:** every investigation starts a new process, so llama.cpp evaluates the system prompt each time.
- **Improved:** all investigations run in one process. The system prompt's key-value cache is evaluated once and
  restored before each question, so each question starts from the same state.

**Controls.**
- The model's input and the evidence requirements are identical in both.
- Both run on the same 20 cases and the same hardware.

**What is recorded per investigation.**
- Latency, including tools, retrieval and validation.
- Input and output tokens, and model and tool calls.
- Peak resident memory.
- Energy, labelled by how it was obtained:
  - CPU energy from Intel RAPL when run as root, labelled *measured*;
  - otherwise CodeCarbon's load-based estimate, labelled *modelled*;
  - RAM energy is always modelled.

Detector training is reported separately (Section 4.1).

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
Table: accuracy (95% CI), macro F1, false-positive rate, coverage, abstention, incomplete rate, decided accuracy, tool
completion, evidence resolution, unsupported-claim rate; confusion matrix including `insufficient_evidence`.

### 4.3 Faithfulness — **TO FILL**
- F1: draft rejection rate and reasons.
- F2: plan and reasoning agreement, with mismatch examples.
- F3: local accuracy error, and comprehensiveness and sufficiency at k = 1, 3, 5 against random.
- Development example, case-000002 (port_scan 0.9932):
  - erasing the top 1, 3 and 5 TreeSHAP columns drops the score by 0.55, 0.83 and 0.94;
  - erasing 1, 3 and 5 random columns drops it by 0.05, 0.38 and 0.50;
  - local accuracy error is 7.5 × 10⁻¹⁴.

### 4.4 Manual audit — **TO FILL** (by the author)

### 4.5 Evidence-removal diagnostic — **TO FILL**

### 4.6 Quality and resources: baseline against improved — **TO FILL**
Table: latency, prompt preparation, tokens, calls, peak memory, energy (measured or modelled), and accuracy and macro
F1 for both configurations.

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
- **Actionable rejections matter.**
  - A correct draft was turned back with "cite inspection confirming the same observed feature value". The model
    resent it unchanged until its context ran out.
  - Naming the exact event IDs to cite was needed.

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
- Breiman, L. (2001). Random Forests. *Machine Learning*, 45(1), 5–32.
- DeYoung, J., Jain, S., Rajani, N. F., Lehman, E., Xiong, C., Socher, R., Wallace, B. C. (2020). ERASER: A Benchmark
  to Evaluate Rationalized NLP Models. *ACL 2020*. (Cited through Jacovi & Goldberg, 2020; not in `papers/`.)
- Grinsztajn, L., Oyallon, E., Varoquaux, G. (2022). Why do tree-based models still outperform deep learning on
  typical tabular data? *NeurIPS 2022 Datasets and Benchmarks*.
- Jacovi, A., Goldberg, Y. (2020). Towards Faithfully Interpretable NLP Systems: How Should We Define and Evaluate
  Faithfulness? *ACL 2020*, 4198–4205.
- Lundberg, S. M., Lee, S.-I. (2017). A Unified Approach to Interpreting Model Predictions. *NeurIPS 2017*.
- Lundberg, S. M., Erion, G., Chen, H., et al. (2020). From local explanations to global understanding with
  explainable AI for trees. *Nature Machine Intelligence*, 2, 56–67. (Preprint: arXiv:1905.04610, 2019.)
- MITRE ATT&CK: T1046, T1110.001, T1499.001 (retrieved 2026-12-14). <https://attack.mitre.org/>
- Nmap Project (G. Lyon). Nmap Reference Guide: Port Scanning Basics; Port Scanning Techniques.
- Qwen Team (2025). Qwen3 Technical Report. arXiv:2505.09388.
- RFC 791 (Internet Protocol), RFC 959 (FTP), RFC 4987 (TCP SYN Flooding Attacks and Common Mitigations), RFC 9293
  (TCP). IETF.
- Shwartz-Ziv, R., Armon, A. (2022). Tabular data: Deep learning is not all you need. *Information Fusion*, 81, 84–90.
- Yao, S., Zhao, J., Yu, D., Du, N., Shafran, I., Narasimhan, K., Cao, Y. (2023). ReAct: Synergizing Reasoning and
  Acting in Language Models. *ICLR 2023*.
- Zeek Project. Zeek documentation: base/protocols/conn/main.zeek (conn.log fields).

## Appendices (separate files)
- A. Detector: `docs/final-report/intrusion-model.md`.
- B. Design decisions: `docs/final-report/decisions/`.
- C. Evaluation case plan: `docs/final-report/evaluation-cases.md`.
- D. Capability questions and answer sheet: `docs/final-report/capability-questions.md`.
- E. Sample incident report, its assessment and trace — **TO FILL**.
- F. Hardware graphs and reasoning excerpts — **TO FILL**.
- G. How to run: `HOW_TO_RUN.md`.
