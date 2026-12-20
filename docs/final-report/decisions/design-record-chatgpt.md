# Design Decisions and Investigation Improvements
## Evidence-Based Network Security Agent for O-RAN

**Purpose:** Record the architectural choices, implementation refinements, empirical observations, and limitations discussed during the development of the local network security agent. This document is intended as source material for the methodology, design rationale, evaluation, and discussion sections of the final report.

**Scope:** The document describes our project decisions and observed traces. It is not a literature review. Experimental results are from individual runs, not statistically validated benchmark averages. The implementation status refers to the version restored after the database-query optimization patch was rolled back.

---

## 1. Architectural design decisions

### 1.1 Separate the language model from analytical computation

**Problem:** A language model alone cannot reliably calculate intrusion predictions, numerical feature attributions, or database statistics. Asking it to generate these results directly risks unsupported conclusions.

**Decision:** Use the LLM as an investigation coordinator. Delegate analytical and deterministic operations to specialized tools.

| Component | Responsibility |
|---|---|
| Local LLM | Query categorization, planning, tool selection, interpretation, and response generation |
| Flow database and query tool | Retrieve actual network flows and matching counts |
| Traffic inspection | Interpret observed traffic and compare it with a benign reference |
| Intrusion detector | Predict intrusion classes using a trained classifier |
| TreeSHAP | Calculate signed contributions of features to model predictions |
| Security knowledge retrieval | Retrieve relevant security literature passages |
| Scratchpad | Store complete tool results and support selective retrieval |
| Evidence validator | Independently verify structural consistency and cited evidence |
| Tracing and hardware monitoring | Record execution events and resource consumption |

This separation keeps model predictions and feature attributions grounded in actual algorithmic outputs. The LLM interprets these results rather than inventing them.

### 1.2 Select a lightweight local LLM

**Decision:** Investigate locally executable quantized language models instead of relying on cloud-hosted inference.

The principal experimental configuration was:

| Setting | Value |
|---|---|
| LLM | Qwen3-1.7B |
| Model format | GGUF, Q8_0 quantization |
| Processor | 13th-generation Intel Core i7-1355U |
| Inference | CPU, six threads |
| Context window | 8,192 tokens |
| Thinking mode | Disabled in the observed experiments |
| Random seed | 42 |

**Motivation:** Local execution reduces dependence on external inference services, supports network data privacy, and allows the computational requirements of resource-constrained deployment to be measured. These are design objectives, not a formal security or privacy guarantee.

### 1.3 Adopt planning-augmented ReAct

**Problem:** An iterative ReAct agent can repeatedly select actions without establishing an overall investigation goal or evaluating whether the actions make progress.

**Decision:** Explicitly instruct the LLM to form a short initial plan, identify required evidence, select tools, observe results, and revise its plan when necessary.

The existing `thought` field is reused for a concise plan summary or next step. A separate mandatory planning inference was avoided to reduce CPU overhead. The grammar limits this field to 150 characters, so it is a brief operational summary rather than a detailed plan.

```mermaid
flowchart TD
    U[User query] --> C[Select query category]
    C --> P[Identify goal and required evidence]
    P --> T[Select next tool]
    T --> X[Python executes tool]
    X --> O[Observe result and evidence ID]
    O --> R[Evaluate and revise plan]
    R --> D{Sufficient evidence?}
    D -- No --> T
    D -- Yes --> A[Generate structured answer]
    A --> V[Independent evidence validation]
    V --> F[Response, report and trace]
```

If evidence cannot be obtained, or the investigation budget is exhausted, the agent should terminate with an appropriately qualified response or an insufficient-evidence decision. The implemented agent is a planning-instructed ReAct loop, not a separate formal planner.

---

## 2. Investigation quality improvements

### 2.1 Category-specific investigation and output schemas

**Problem:** Not every request requires the complete investigation pipeline. Counting flows, for example, does not require classifier inference, TreeSHAP or literature retrieval.

**Decision:** Classify the request into a query category and provide category-specific required tools and structured output fields.

| Query category | Required evidence-producing tools |
|---|---|
| `flow_query` | Flow query |
| `traffic_comparison` | Flow query and traffic inspection |
| `prediction_explanation` | Flow query, intrusion detector and TreeSHAP |
| `evidence_summary` | Flow query, intrusion detector, TreeSHAP and traffic inspection |
| `security_knowledge` | Security knowledge retrieval |
| `full_investigation` | All five core tools: query, inspection, detection, explanation and knowledge retrieval |
| `unsupported_query` | No required tool; explain why available data cannot answer the request |

This design allows the assistant to produce an answer appropriate to the actual question, instead of forcing every question into a single-flow investigation format. The category is normally selected by the LLM unless explicitly fixed by the caller.

### 2.2 Autonomous flow discovery

**Problem:** When a request did not contain a flow ID, early investigations sometimes invented placeholders such as `case-NNNNN` or attempted to query a nonexistent flow.

**Decision:**

- Do not invent flow identifiers.
- Discover candidate flows using observed database attributes.
- Use only flow IDs explicitly supplied by the user or returned by successful queries.
- Run the detector before describing a candidate as belonging to a predicted intrusion class.
- For a single-flow investigation, explicitly select the real target and query that flow.
- Do not interpret opaque flow-ID order as chronological order.

This enables users to ask natural-language discovery questions without already knowing the database's identifiers.

### 2.3 Network data schema and label isolation

**Problem:** Incorrect assumptions about database attributes can generate syntactically valid but semantically incorrect SQL.

**Decision:** Include the available schema and essential tool signatures in the system prompt and expose detailed attribute types, units and examples through `tool_guide`.

For example, `proto` and `conn_state` are text fields, not numeric codes. The following conditions have different meanings:

```sql
-- Incorrect assumption about stored categorical values
proto = 1 AND conn_state = 5

-- Correct example for rejected TCP connections
proto = 'tcp' AND conn_state = 'REJ'
```

The running agent uses a label-free flow database. It does not receive the evaluator-only ground-truth intrusion labels through the traffic query tool. Its class claims must come from the intrusion detector. This separation helps avoid leaking the evaluation target into the investigation input.

The exposed dataset also does not provide timestamps, IP addresses or payload contents. The agent cannot establish chronology or attacker identity from unavailable fields.

### 2.4 External scratchpad memory

**Problem:** Returning all tool output directly to the LLM quickly consumes the finite context window.

**Decision:** Store complete results in a Python-managed external scratchpad, indexed by their evidence event IDs. Send compact observations to the LLM and allow it to retrieve additional details selectively.

```mermaid
flowchart LR
    L[LLM] --> T[Tool execution]
    T --> S[External scratchpad: full result]
    T --> O[Compact result and evidence ID]
    O --> L
    L --> Q[Read scratchpad]
    Q --> S
    S --> R[Selected rows and fields]
    R --> L
```

The scratchpad supports:

- Selection by original tool event ID.
- Pagination and row limits.
- Selection by flow ID.
- Field projection.
- Retrieval of complete grouped TreeSHAP contributions.

For example, a flow query returns a matching count and saved flow IDs, while the full flow records remain available in the scratchpad. The LLM need not load all records to answer a count query.

Scratchpad reads are not independent sources of evidence. Citations must refer to the original successful event that generated the data.

### 2.5 Avoid arbitrary sandboxed code execution

A sandboxed Python or general-purpose computation tool was considered to allow more flexible investigation operations.

**Decision:** Do not implement this capability for the current assignment. The existing scratchpad operations, database querying and dedicated analytical tools provide sufficient flexibility for the intended tasks.

This avoids expanding implementation complexity and the execution surface unnecessarily.

---

## 3. Explainability and evidence reliability

### 3.1 Separate intrusion classification from explanation

**Decision:** Use a trained Random Forest intrusion detector and TreeSHAP for feature attribution.

The detector produces class scores. TreeSHAP produces signed contributions for the predicted class. The LLM interprets these numerical results; it does not calculate or invent them.

The explanation should consider:

- Predicted class and recorded prediction score.
- Actual feature values.
- Base value and signed feature contributions.
- Strongest absolute contribution and strongest available opposing contribution.
- Observed traffic and benign-reference differences.
- Conflicting evidence and alternative explanations.

A positive SHAP contribution increases the explained predicted-class score relative to the baseline; a negative contribution decreases it. These contributions explain the classifier's output, not the causal mechanism or definitive occurrence of an attack. The detector's scores should not be treated as calibrated probabilities without separate calibration evidence.

### 3.2 Synthesize multiple evidence sources

**Decision:** Construct an investigation by combining evidence rather than simply reproducing separate tool outputs.

| Evidence source | Question it helps answer |
|---|---|
| Intrusion detector | What does the trained model predict? |
| TreeSHAP | Which features contributed to that prediction, and in which direction? |
| Traffic inspection | What network behaviour was actually observed? |
| Benign reference | How does the observed behaviour differ from typical benign traffic? |
| Security literature | Is the interpretation consistent with the retrieved security knowledge? |

The final assessment should distinguish observations, model predictions, feature attributions and scientific interpretation.

### 3.3 Keep evidence IDs traceable

Every original tool execution is assigned an event ID within the investigation. A generated finding should cite the successful evidence event that supports it.

```json
{
  "claim": "The database contains 13,104 flows.",
  "evidence_ids": ["EV-0002"],
  "source_citations": []
}
```

This supports auditing and reproducibility by connecting claims to the exact original output. Event IDs restart per investigation, so the investigation ID is needed to identify the global context of an event.

### 3.4 Separate tool evidence from scientific source citations

**Decision:** Use two distinct citation mechanisms.

| Field | Purpose |
|---|---|
| `evidence_ids` | Reference successful evidence-producing tool events |
| `source_citations` | Reference specific knowledge passages |
| `passage_id` | Identify a retrieved knowledge passage |

A source citation consists of an evidence ID pointing to the original knowledge retrieval and a passage ID identifying the retrieved text. Python enriches the citation with available document metadata. Exact page, section or paragraph coordinates must not be invented when the knowledge collection does not contain them.

The knowledge layer uses local BM25 lexical retrieval over security passages rather than an embedding/vector database. A small number of relevant passages are returned, with source identifiers for traceability. This is separate from the network traffic database.

### 3.5 Enforce citation constraints through dynamic grammar

**Observed problem:** For simple database questions, the model repeatedly invented a knowledge passage citation such as:

```json
{"evidence_id": "EV-0002", "passage_id": "1"}
```

Here, EV-0002 was a database query result, not a knowledge retrieval. The independent validator correctly marked the response incomplete.

**Decision:** Restrict the final-answer grammar so that `source_citations` must be an empty array whenever no successful, available knowledge passages exist.

```json
"source_citations": []
```

This structural constraint requires no additional LLM inference call. Prompt instructions were also clarified.

**Remaining limitation:** When knowledge passages are available, the grammar does not yet restrict every citation to its exact valid evidence-event/passage pair. The independent validator checks those references afterward.

### 3.6 Independently validate structured responses

The validator is a deterministic Python component, separate from the language model.

| Validation component | Responsibility |
|---|---|
| Schema validation | Check that the response conforms to its structured schema |
| Tool validation | Check that required evidence-producing tools succeeded |
| Evidence validation | Resolve cited original events and detect missing or invalid references |
| Source validation | Verify that cited passages belong to successful knowledge retrievals |
| Structural validation | Check consistency between category, target flow, claims and supporting evidence |
| Numerical SHAP checks | Compare stated feature values and signed contributions with original results |

A failed validation must not be presented as a verified completed investigation. For selected investigation categories, the harness can reject an invalid answer and allow correction within the remaining budget. If the budget is exhausted, an insufficient-evidence fallback can be produced.

**Important distinction:** Structural validity and citation validity do not establish that every natural-language claim is correct or entailed by its cited evidence. Factual review remains a separate evaluation task.

### 3.7 Explicit insufficiency and uncertainty

The LLM must not be forced to provide a definitive security conclusion when evidence is absent or conflicting.

Structured responses therefore include relevant fields for:

- Limitations.
- Missing evidence.
- Uncertainty.
- Conflicting evidence.
- Alternative explanations.
- Insufficient-evidence decisions.

Unsupported temporal or identity questions should be answered by explaining the data limitations, rather than fabricating timestamps or identifying an attacker.

---

## 4. Resource and performance optimizations

### 4.1 Hybrid system prompting

**Problem:** Large initial prompts increase prefill computation and occupy context before the investigation begins.

**Decision:** Keep essential responsibilities, short tool signatures, categories, evidence rules and planning instructions in the system prompt. Provide detailed tool schemas, data types, units and examples through on-demand tool guides.

| Initial prompt | On-demand documentation |
|---|---|
| Agent responsibilities and constraints | Detailed tool arguments |
| Essential tool signatures | Database attribute meanings and units |
| Query categories | Complete examples |
| Planning instructions | Interpretation guidance |
| Evidence rules | Extended tool documentation |

At one optimization stage the prompt was reduced from approximately 1,925 words to 531 words. It was subsequently expanded to add planning, citation and count-query instructions. These are approximate word counts, not token counts.

Hybrid prompting introduces a trade-off: a smaller initial prompt reduces prefill and context occupancy, but the LLM may misuse unfamiliar attributes if it fails to consult the relevant documentation.

### 4.2 Reuse the system prompt KV cache

**Decision:** Evaluate the system prompt once and reuse its cached prefix for later questions within the same running model process.

Each independent question starts from the system-prompt prefix rather than retaining the previous investigation's complete conversation. The prefix cache saves repeated computation but still occupies part of the context window. Launching a separate process may require evaluating the prompt again.

Observed preparation times from a four-question session:

| Query | Preparation state | Time (ms) |
|---|---|---:|
| Q01 | Evaluated | 43,731.963 |
| Q02 | Cached | 9.682 |
| Q03 | Cached | 9.255 |
| Q04 | Cached | 11.358 |

These measurements demonstrate substantial savings in the prompt-preparation step, not necessarily the same reduction in total end-to-end investigation time.

### 4.3 Compact tool observations

| Tool | Context optimization |
|---|---|
| Flow query | Return the complete matching count, saved IDs and pagination metadata rather than every matching record |
| TreeSHAP | Return the most influential grouped features and preserve full grouped attributions externally |
| Scratchpad | Retrieve selected evidence records, fields or pages only when needed |
| Knowledge retrieval | Return a small set of relevant passages |
| Tool guide | Load extended documentation only when requested |

The matching count is different from the number of saved rows. A single returned row can be sufficient to answer a count query using `total_matching`.

### 4.4 Dynamic budget management

**Decision:** Determine the generation allowance from the remaining context capacity, while reserving room for a final structured answer.

The earlier implementation treated a configured maximum reply length too much like a fixed reservation. The optimized implementation separates the configured ceiling from the actual token budget. It also uses a compact action format and a limited `thought` field.

The final-call grammar permits only an answer when the investigation reaches the relevant budget limit. Evidence should be reduced or retrieved selectively when a complete tool observation would exceed available context.

### 4.5 Hardware and execution monitoring

**Decision:** Retain hardware monitoring and detailed traces for resource-aware evaluation.

Measurements include:

- Total execution time and per-event duration.
- Prompt preparation time.
- Model and tool call counts.
- Input and output token counts.
- Context occupancy.
- CPU and memory utilization.
- Temperature.
- Energy consumption and estimated emissions where supported by the monitoring backend.

The hardware configuration, model hash, input hashes, sampling settings and library versions are recorded to aid reproducibility. Actual energy measurement type and limitations should be reported from the selected monitoring backend.

---

## 5. Experimental observations

### 5.1 Earlier versus planning-augmented count query

For a question asking for the total number of database flows, the following individual executions were observed.

| Metric | Earlier execution | After planning and prompt changes |
|---|---:|---:|
| Total execution time (s) | 110.3 | 74.7 |
| Model calls | 6 | 2 |
| Tool calls | 5 | 1 |
| Cumulative input tokens | 7,856 | 2,419 |
| Output tokens | 415 | 163 |
| Prompt preparation (s) | 23.95 | 33.67 |
| Database count generated | Incorrect | 13,104, correct |
| Final validation | Incomplete | Incomplete (invalid knowledge citation) |

The later run reduced cumulative input tokens by approximately 69.2%, model calls by 66.7%, tool calls by 80%, and total execution time by 32.3%. These are descriptive comparisons of the observed executions. They are not controlled ablation results: planning, count-query examples and prompt content changed together. A correct count did not yet produce a validated completed response because of the citation error.

### 5.2 Database querying after citation grammar restriction

A subsequent four-question session was evaluated after the citation restriction.

| ID | Question | Observed result | Model calls | Tool calls | Time (s) | Task status |
|---|---|---|---:|---:|---:|---|
| Q01 | How many flows are available in the database? | 13,104; unnecessary qualification as “up to” | 2 | 1 | 111.6 | Completed |
| Q02 | How many flows use TCP? | 10,350; irrelevant missing-evidence statements | 2 | 1 | 66.6 | Completed |
| Q03 | Find five rejected connection-state flows | Incorrect category and invalid filter; failed to retrieve matching flows | 20 | 19 | 371.8 | Incomplete |
| Q04 | Count TCP flows with more than 10 source packets and zero destination bytes | 1,587; duplicate finding and irrelevant pagination limitation | 2 | 1 | 22.9 | Completed |

**Descriptive results:**

- Task completion rate: 3/4 = 75%.
- Correct query-category selection: 3/4 = 75%.
- Source validation passed in all four responses: 4/4 = 100%.
- Total observed execution time: 572.9 seconds.
- Q03 accounted for approximately 65% of total time.

The final source validation pass rate confirms that no invalid source citations were present in these database-only responses. It does not establish knowledge citation accuracy for literature-based queries; Q03's fallback contained no citations. Correctness of the numerical results is consistent with the observed tool outputs; independent ground-truth verification should be performed against the local database.

### 5.3 Failure analysis: rejected connection-state query

Q03 exposed four distinct problems:

1. **Category selection:** The model chose `full_investigation` instead of `flow_query`.
2. **Schema interpretation:** It used fabricated numeric categorical codes (`proto = 1 AND conn_state = 5`) rather than the actual text representation.
3. **Loop termination:** It continued incrementing the offset despite `total_matching = 0` and `next_offset = null`. Exact duplicate-call detection did not stop it because each offset differed.
4. **Unsupported conclusion:** On its final call, the model attempted to invent a detector prediction, score and SHAP contribution without executing the corresponding tools.

The validator rejected the unsupported final assessment and a safe insufficient-evidence response was returned.

The intended database condition is `conn_state = 'REJ'` with limit 5 and offset 0. The trace confirms at least one rejected flow exists; the exact total matching rejected flows was not established by that failed run.

### 5.4 Identification of the computational bottleneck

For Q03:

| Component | Measured duration |
|---|---:|
| All LLM calls | 371.702 s |
| All 19 database calls | 0.045 s |
| Whole investigation | 371.8 s |

The dominant cost was LLM inference, not database execution. Therefore, eliminating nonproductive inference loops is a priority for resource-constrained deployment.

This failure happened without exhausting the context window. Context compression alone would not correct the wrong category, incorrect query condition or ineffective loop termination.

---

## 6. Evaluation design decisions

A benchmark of 20 questions was designed to cover several investigation capabilities, rather than evaluating only the final answer.

| Benchmark group | Questions | Capability |
|---|---:|---|
| Database querying | Q01–Q04 | Counting, filtering, listing and compound predicates |
| Traffic inspection and intrusion detection | Q05–Q08 | Inspecting a real flow, detector predictions and autonomous flow discovery |
| TreeSHAP explanation | Q09–Q11 | Correct interpretation of feature contributions and consistency with traffic |
| Benign comparison | Q12–Q13 | Comparing observed behaviour with normal-reference data |
| Knowledge retrieval | Q14–Q16 | Literature-based grounding and cross-tool synthesis |
| Multi-step investigation | Q17–Q18 | Planning and keeping multiple evidence sets separate |
| Insufficient evidence and hallucination resistance | Q19–Q20 | Recognition of unavailable chronology and attacker identity |

Proposed evaluation dimensions:

- Answer correctness against independent ground truth.
- Query-category accuracy.
- Tool selection and execution success.
- Planning quality and avoidance of unnecessary operations.
- Evidence grounding and citation accuracy.
- Numerical faithfulness to detector and TreeSHAP outputs.
- Appropriate recognition of limitations.
- Task completion rate.
- Execution time, token use and hardware-resource efficiency.

A suggested custom manual evaluation rubric allocates 3 points for answer correctness, 2 for evidence grounding, 2 for tool selection, 1 for planning quality, 1 for citation correctness and 1 for recognition of limitations. This gives 10 points per question and 200 points across 20 questions. It is a proposed project-specific rubric, not an established standardized metric.

Only the first four database questions were evaluated in the cited four-query session. The remaining benchmark tasks require actual execution and independent factual assessment.

For a controlled experiment, hold the dataset, detector, knowledge collection, seed, context length, sampling settings and hardware constant where possible. Compare the original ReAct prompt, hybrid prompt, planning-augmented design and future compression strategy separately. Report repeated-run variation instead of interpreting single-run latency comparisons as causal effects.

---

## 7. Decisions considered, experimental changes reverted, and future work

The following distinctions are essential in the final report.

| Decision | Status in the restored version |
|---|---|
| Specialized tools and independent validation | Implemented and retained |
| LLM-selected query categories | Implemented and retained |
| Autonomous discovery using real flow IDs | Implemented and retained |
| External scratchpad and selective reads | Implemented and retained |
| TreeSHAP-based explanation | Implemented and retained |
| Hybrid prompting and explicit planning instructions | Implemented and retained |
| KV cache reuse and dynamic context budgeting | Implemented and retained |
| Empty-source-citation grammar when no knowledge passages exist | Implemented and retained |
| Hardware monitoring and investigation traces | Implemented and retained |
| Arbitrary sandboxed code execution | Considered; not implemented |
| Fixed rule-based database category routing | Experimentally implemented; reverted |
| Python rejection of exhausted pagination offsets | Experimentally implemented; reverted |
| Early termination after repeated failed identical filters | Experimentally implemented; reverted |
| Additional SQL categorical type restrictions | Experimentally implemented; reverted |
| Automatic configuration normalization | Experimentally implemented; reverted |
| Exact duplicate-finding removal | Experimentally implemented; reverted |
| Context compression | Proposed; not implemented |
| Full grammar restriction to actual evidence and passage ID pairs | Proposed; partially implemented through empty-citation restriction only |
| Automated factual entailment or claim verification | Not implemented |

The last database-query patch was rolled back at the user's request. The earlier citation grammar fix was retained. The rollback reconstructed the preceding prompt from the last complete prompt supplied and the confirmed citation rule; any additional local prompt edits should be checked against the user's own version.

### 7.1 Proposed adaptive context compression

The proposed compression mechanism would monitor actual context occupancy and initiate a checkpoint when the available context approaches a threshold. The LLM could summarize the investigation's objective, accomplished steps, relevant evidence IDs, remaining questions and uncertainty, while Python preserves the original evidence and full trace.

The approach should retain access to raw scratchpad data and validate the identifiers carried into the checkpoint. It must not replace the original evidence or invent new facts. Its additional inference cost and potential information loss need to be evaluated.

### 7.2 Proposed additional citation and factual constraints

Future work could restrict generated evidence IDs and knowledge passage pairs to real available events. This would further prevent hallucinated references at generation time.

A separate factual validation mechanism would still be required to determine whether the claims are actually supported by the referenced evidence, beyond merely checking that a reference exists.

### 7.3 Proposed failure recovery improvements

The benchmark identified the need for better category selection, schema awareness and loop termination. Deterministic safeguards can reduce unnecessary iterations when a query has no further pages or repeatedly fails. These controls must be evaluated as separate architectural changes rather than reported as features of the restored version.

---

## 8. Final architectural summary

```mermaid
flowchart TD
    U[Natural-language query] --> L[Local LLM: categorization, planning and ReAct]
    P[Hybrid system prompt and KV cache] --> L
    L --> T[Specialized analytical tools]
    T --> Q[Flow query]
    T --> I[Traffic inspection]
    T --> D[Intrusion detector]
    T --> S[TreeSHAP]
    T --> K[Knowledge retrieval]
    T --> G[Tool guide]
    Q --> M[External scratchpad and compact observations]
    I --> M
    D --> M
    S --> M
    K --> M
    G --> L
    M --> L
    L --> A[Grammar-constrained structured answer]
    A --> V[Independent evidence validator]
    V --> R[Response, validation and report]
    T --> H[Trace and hardware monitoring]
    L --> H
```

Each component has a distinct responsibility. The database supplies observed flow information; the classifier detects patterns; TreeSHAP produces feature attributions; literature retrieval provides scientific context; the LLM coordinates and synthesizes evidence; and the validator independently verifies the structured result.

---

## 9. Suggested report-ready methodology paragraph

The proposed system adopts a lightweight, planning-augmented ReAct architecture for evidence-based network security investigations. Rather than relying on the language model to perform analytical computations directly, the system delegates traffic inspection, intrusion classification, feature attribution and security knowledge retrieval to specialized tools. An external scratchpad preserves detailed evidence while allowing selective retrieval, reducing unnecessary context occupancy. Hybrid prompting, compact tool observations and system prompt KV cache reuse are employed to improve inference efficiency on resource-constrained hardware. Category-specific response schemas and grammar-constrained generation improve structural consistency, while an independent evidence validator checks evidence references, specified numerical consistency and required analytical operations. The system explicitly supports insufficient-evidence decisions, allowing investigations to express limitations rather than presenting unsupported security claims as verified conclusions. The resulting design separates the probabilistic reasoning and interpretation performed by the language model from the deterministic analytical and structural operations performed by the underlying software.

**Central design principle:** Maximize the LLM's role in planning, interpretation and evidence synthesis while delegating directly computable operations and verifiable constraints to conventional software and mathematical algorithms.

---

## 10. Notes for the final report

- Use the assignment, descriptor paper and relevant ReAct, SHAP/TreeSHAP, retrieval and faithfulness literature as formal references; no bibliographic citations are invented in this project decision record.
- Label all observed timing results as individual measurements unless repeated controlled experiments have been performed.
- Keep implementation status separate from proposed improvements and reverted experiments.
- Do not equate a valid evidence citation with factual correctness, a model prediction with a proven attack, or SHAP attribution with causal explanation.
- When reporting completion rates, distinguish structural validation from independent factual review.
