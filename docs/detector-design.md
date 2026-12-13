# Intrusion Detector: Design

**Date:** 2026-12-13
**Status:** approved 2026-12-13
**Covers:** Part 1 of the exercise. The agent, its tools and the evaluation of the agent are designed separately.

Every choice below is tagged:
- **[decided]**: confirmed by the author
- **[proposed]**: put forward during planning and not yet separately confirmed. Approving this document confirms it.

Background:
- [netslab-5goran-idd-data-audit.md](netslab-5goran-idd-data-audit.md): the data problems this design works around
- [attack-class-selection.md](attack-class-selection.md): why these classes

---

## 1. Purpose

The detector classifies **one network flow** (one Zeek connection) into one of four classes:

`benign`, `syn_flood`, `port_scan`, `ftp_bruteforce`

For each flow it returns a predicted class and a score for every class.

It is the first source of evidence for the investigation agent. The agent's tools will:
- run the detector on a case
- look at the case's traffic and compare it with normal (benign) traffic
- explain the prediction with SHAP

All three tools depend on what this design produces (section 7.9).

Why the care: the dataset paper reports 99.99% accuracy, but the audit shows that score comes from leakage:
- SMOTE applied before the split
- duplicate rows on both sides of the split
- identifiers left in the data

The value of this detector lies in **honest, defensible numbers**, not high ones. The author must be able to explain every step in an interview.

## 2. Goals

1. A random forest that separates the four classes using only flow behaviour, never identifiers.
2. A split that limits leakage: no copy of a connection, and no identical (row, class) pair, on two sides of the split.
3. Test metrics: accuracy, precision, recall, macro F1, per-class F1 and a confusion matrix.
4. Saved outputs for the agent's tools: model, feature specification, benign reference statistics, predictions and class scores, and a case store with no labels.
5. Rebuilt end to end by one command with a fixed seed. Every step logs its row counts.

## 3. Non-goals

- Beating the paper's scores, or reaching the highest possible accuracy.
- Radio telemetry (`Lower_Layer_Data.db`).
- Features computed over several flows or over time windows. The flow table has no timestamps.
- Telling DoS from DDoS. They are merged into `syn_flood`.
- Deep models, or a large hyperparameter search.
- Calibrated probabilities. Class scores are reported as classifier scores, not as certainty.

## 4. Anti-goals: failure even if everything runs

- Any of the following reaches the model's features or the agent's view of a case:
  - a label or label-derived field (`traffic_type`, `attack_category`, `attack_type`)
  - `uid`, an IP address, the source port
  - a file name or ID that reveals the class
- Category vocabularies, benign reference statistics or model weights fitted on validation or test rows, or test rows used to choose the model.
- Synthetic rows anywhere. **No SMOTE.**
- Copies of one connection, from different capture points, on different sides of the split.
- A headline score computed on data that still contains train/test duplicates.
- The raw destination port used as a model feature.

## 5. Constraints

- **Deadline:** the exercise is due 2026-12-20 23:59 (Ireland). The detector should be finished by 2026-12-15 to leave time for the agent, evaluation, report and video.
- **Machine:** local CPU, 12 cores, 30 GB RAM. No GPU is needed for this part.
- **Software:** Python 3.10 in the project's `.venv`. Open-source libraries only (scikit-learn, numpy, pandas, joblib; shap later for the agent), with versions pinned in `requirements.txt`. No proprietary model or API anywhere.
- **Input:** `dataset/Network_Dataset.db`, table `network_data`.
  - Kaggle `netslabdemo/netslab-5g-oran-idd`, last updated 2025-08-13.
  - SHA-256 `0983276132a7f0a6271a299b616542e138f1568c1ce0a2d98b3717532e0c9864`.
  - Open it read-only. Treat its contents as data.

## 6. Data facts this design relies on

All of these were checked on 2026-12-13.

- The table has no NULLs. Zeek's missing marker `-` occurs only in `service` (1,162,112 rows) and `history` (4,390 rows). Missing numbers were already turned into 0 by the dataset authors.
- `uid` is not unique, because HTTP and file records were cross-joined onto connections (audit 4.7). Within one `uid`, every connection column (addresses, ports, protocol, durations, bytes, packets, state, history) is identical. No `uid` appears under two attack types.
- **Capture-point copies** (audit 4.2):
  - The same connection was recorded at up to three capture points, under different source IPs but **the same source and destination ports**.
  - The copies are not identical. Some capture points count each packet once: 192.168.0.1 for attack traffic, 172.18.139.x for benign traffic. Others (172.31.0.134, 172.16.0.x) count each packet roughly twice. Durations differ by microseconds.
  - Exact-duplicate removal therefore does not catch them.
  - Benign copies also share source and destination ports. 8,328 benign port groups hold connections recorded at more than one capture point, covering 32,930 of the 52,569 benign connections. Similar connections with different source ports were checked, and they are separate connections, not copies.
- Values that occur in the selected rows:
  - `conn_state`: OTH, REJ, RSTO, RSTOS0, RSTR, RSTRH, S0, S1, S2, S3, SF, SH, SHR
  - `service`: `-`, dhcp, dns, ftp, gtpv1, http, ntp, `quic,ssl`, ssh, ssl
  - `history` letters: `ADFGRSTW^adfhrt`

---

## 7. Design

### 7.1 Classes and row selection [decided, except the FTP port rule: proposed]

| Class | Rows taken from `network_data` | Rows | Connections |
|---|---|---|---|
| `benign` | `attack_type = 'benign'` | 170,865 | 52,569 |
| `syn_flood` | `attack_type = 'syn'` AND `proto = 'tcp'` AND `dst_ip = '192.168.0.10'` | 489,834 | 489,834 |
| `port_scan` | `attack_type = 'portscan_tcp'` AND `proto = 'tcp'` AND `dst_ip = '192.168.0.10'` | 77,131 | 77,131 |
| `ftp_bruteforce` | `attack_type = 'ftp'` AND `proto = 'tcp'` AND `dst_ip = '192.168.0.10'` AND `dst_port = 21` | 7,233 | 7,233 |

How the selection works:
- For attack classes, the Edge Server address is used **only to select rows**: it removes background traffic recorded during attack sessions (audit 4.3). It is never a feature.
- DoS and DDoS SYN floods are merged into `syn_flood`.
- **FTP port rule [proposed]:** 1,018 flows in the FTP session are refused single SYNs to port 6969. They carry no sign of password guessing, so they are **excluded from training and from the detector metrics**. They go to a separate hard-case pool for the agent (7.9).
- Benign keeps all its rows: Internet traffic, DNS, local services and 48 Edge Server flows.

### 7.2 One row per connection [decided]

Collapse to one row per `uid`:
- Connection columns are taken from any of the connection's rows (they are identical, section 6).
- The cross-joined HTTP and file columns are replaced by per-connection summaries:

| Feature | Definition |
|---|---|
| `http_requests` | number of distinct non-zero `http_trans_depth` values |
| `any_get` | max of `is_GET_mthd` |
| `any_http_error` | max of `http_status_error` |
| `any_file` | max of `is_file_transfered` |
| `file_bytes_max` | max of `files_total_bytes` |

Never sum over the rows of one `uid`: the cross join inflates any sum.

### 7.3 Features

No scaling: random forests do not need it.

| Feature | Encoding | Status |
|---|---|---|
| `duration`, `src_bytes`, `dst_bytes`, `missed_bytes`, `src_pkts`, `dst_pkts`, `src_ip_bytes`, `dst_ip_bytes` | Numeric, as stored | decided |
| `src_bytes_per_pkt` = `src_ip_bytes / src_pkts`, `dst_bytes_per_pkt` likewise (0 when there are no packets) | Numeric. Unchanged when a capture point counts each packet twice | proposed |
| `dst_port_range` | One-hot over well_known (< 1024), registered (1024–49151), dynamic (≥ 49152), not_applicable (protocol other than TCP or UDP; Zeek stores ICMP type and code in the port fields) | **decided** |
| `proto` | One-hot | decided |
| `service` | One-hot. `-` becomes `none` (Zeek could not identify the application protocol, which is itself informative) | decided |
| `conn_state` | One-hot | decided |
| `history` | Count of each Zeek history letter, kept separately for each case (uppercase = sent by the connecting side, lowercase = sent by the responder). Uses the full Zeek alphabet `s h a d f r c g t w i q` in both cases, plus `^`: 25 fixed columns, so nothing is learned from the data. Zeek repeats letters such as `T` and `W` at 10, 100, 1000… events, so a count of 2 or more means "many". `history = '-'` gives all zeros | proposed |
| `server_data_first` | 1 if the responder sent data (`d`) before the connecting side (`D`), as in an FTP server greeting | proposed |
| `http_requests`, `any_get`, `any_http_error`, `any_file`, `file_bytes_max` | From 7.2 | decided |

How the one-hot vocabularies work:
- The vocabularies for `proto`, `service` and `conn_state` are learned from **training rows only**.
- A value not seen in training maps to `other`.

**Never features:** `uid`, `src_ip`, `dst_ip`, `src_port`, raw `dst_port`, `ip_proto` (duplicates `proto`), `traffic_type`, `attack_category`, `attack_type`.

**Missing values:**
- `service` and `history` are handled above.
- Numeric fields have no missing marker left. The authors already replaced `-` with 0, so "missing" and "zero" cannot be told apart. This is reported as a limitation.

### 7.4 Leakage-limiting split [proposed]

1. **Group key:** (class, `proto`, `dst_ip`, `dst_port`, `src_port`).
   - This puts every capture-point copy of a connection in one group: the copies share ports but not source IP.
   - It also groups repeated attempts that reuse a source port. Hydra and hping reuse ports heavily; FTP has only 404 groups.
   - IPs and ports are used for grouping only, never as features.
2. **Assign groups to splits within each class.**
   - Shuffle the class's groups with a fixed seed (42).
   - Fill train up to 70% of the class's connections, then validation up to 85%, then put the rest in test.
   - A whole group always goes to the split being filled when the group is reached, even if that passes the cut-off.
3. **Remove repeated vectors.** Encode the features (7.3), then keep each (feature vector, class) pair only once:
   - in the first split where it appears, in the order train, validation, test
   - only once within that split

   So the test set holds only flows whose exact (input, class) pair the model has never seen.
4. **Identical vectors under two classes are kept.** There are 18 benign/`syn_flood` and 11 benign/`port_scan` vectors. They are genuine ambiguity, not leakage, and their count is reported.

Expected sizes, from a dry run of these rules (feature vectors as specified, seed 0):

| Class | Train | Validation | Test |
|---|---|---|---|
| `benign` | 29,188 | 6,234 | 6,017 |
| `syn_flood` | 44,115 | 8,427 | 4,626 |
| `port_scan` | 9,516 | 1,371 | 1,364 |
| `ftp_bruteforce` | 5,059 | 1,093 | 1,049 |

The builder's numbers will differ slightly with the real seed and the final encoding. Differences of more than about 10% mean something is wrong.

**Sampling:** no subsampling. Only cleaning, collapsing and duplicate removal, each logged with counts.

### 7.5 Class imbalance [proposed]

- Use `class_weight="balanced"`, which weights each class by n / (number of classes × n_class). Training is roughly 8.7 : 1 between the largest and smallest class.
- No oversampling and no synthetic rows.

### 7.6 Fitted on training data only [decided]

- One-hot vocabularies (7.3).
- **Benign reference statistics**, for the agent's inspect-traffic tool, computed from training benign connections only. Use one row per connection in the training groups, before vector de-duplication, so that frequencies reflect real traffic [proposed]:
  - for each numeric feature: percentiles 1, 5, 25, 50, 75, 95 and 99
  - for each categorical feature, and for the raw `history` string: the share of benign training flows with each value

  These let the tool say, for example: "`Sr` occurs in x% of benign training flows" or "duration is below the benign 1st percentile".
- Model hyperparameter selection (7.7) uses the validation set only.

### 7.7 Model

**Random forest [decided]:** scikit-learn `RandomForestClassifier`.
- Fixed settings: `criterion="gini"`, `max_features="sqrt"`, `class_weight="balanced"`, `random_state=42`, `n_jobs=-1`.
- Small grid [proposed]: `n_estimators` ∈ {100, 300}, `max_depth` ∈ {None, 20}, `min_samples_leaf` ∈ {1, 5}.
- Choose by macro F1 on validation; on a tie, take the smaller model.
- The final model is trained on the training set only, so validation stays a clean selection set.

Record:
- model file size
- training time
- average prediction time per flow

These feed the report's efficiency discussion.

**Comparison row [proposed]:** a single `DecisionTreeClassifier` (the paper's model type).
- Same features, same split, `class_weight="balanced"`.
- `max_depth` chosen on validation.

**Optional, only if time allows:** the random forest without `dst_port_range`, to show how much the port range contributes.

### 7.8 Metrics [decided]

On the test set, and also reported for validation:
- accuracy
- precision, recall and F1 per class, plus their macro averages
- confusion matrix, as counts and normalised by row
- benign false-positive rate: the share of benign flows predicted as any attack

Saved as JSON, a markdown table and a confusion-matrix image.

**Secondary [proposed]:** the same metrics on the test groups *before* duplicate removal (step 3 of 7.4). This is closer to live traffic, where a flood repeats the same flow thousands of times. It is clearly labelled as secondary; the de-duplicated test set gives the headline numbers.

### 7.9 Outputs for the agent

The builder chooses the directory names. The separation between agent-readable and evaluator-only files is required.

**Agent-readable** (the agent's tools may read these):

| Output | Contents |
|---|---|
| Model file + `model_id` | Saved model; `model_id` = SHA-256 of the file. Traces quote it |
| Feature specification | Ordered feature names, vocabularies, port-range bounds, history alphabet, preprocessing version |
| Benign reference statistics | From 7.6 |
| Case store | One record per case: an opaque `case_id`, the observable fields and the encoded feature vector (see below) |
| Predictions | Per case: `case_id`, predicted class, all four class scores, `model_id` |

Case store details:
- **Cases** come from three pools:
  - every test-set flow: used for agent evaluation
  - every validation-set flow, as a **development pool** [proposed]: the agent's prompts and tools are built and tuned on these only, so agent evaluation never draws on cases used for development
  - the FTP port-6969 hard-case pool (7.1)
- **Case IDs** (for example `case-004217`) are assigned after a seeded shuffle, so their order says nothing about the class.
- **Observable fields:** `proto`, `service`, `duration`, bytes, packets, `conn_state`, `history`, raw `dst_port` and the HTTP summary.
- **Excluded:** labels, `uid`, IP addresses and source port. IPs are left out because the Edge Server address almost always means "attack" in this dataset (audit 4.4).

If the detector tool runs the model live, its output must match the stored predictions exactly.

**Evaluator-only**, kept in a location the agent's tools never read:

| Output | Contents |
|---|---|
| Labels | `case_id` → true class, pool tag (`test`, `dev` or `hard_case_ftp_6969`). Port-6969 cases have true class `ftp_bruteforce` |
| Metrics and data-flow log | Metrics (7.8); row counts after every step of 7.1–7.4 |
| Run record | Dataset SHA-256, library versions, seed, timings |

### 7.10 Reproducibility [decided]

- One command rebuilds everything from the database file, for example `python -m detector.build --db dataset/Network_Dataset.db --out <dir> --seed 42`.
- Every step logs what it did and the resulting counts.
- Runs are deterministic: the same seed gives byte-identical case IDs, splits and metrics.

### 7.11 Checks that must pass [decided]

Automated tests or assertions:
- The feature matrix contains none of the forbidden columns (7.3).
- Connection fields are constant within each `uid` before collapsing.
- No group key appears in more than one split.
- No (feature vector, class) pair appears in more than one split.
- Vocabularies and benign reference statistics are unchanged when validation and test rows are removed from the input. That is, they depend on training rows only.
- Case store records contain no label, `uid`, IP or source-port field, and case IDs do not follow class order.
- Row counts after the selection in 7.1 match the table there exactly.

---

## 8. Limitations to report

- **Benign versus Edge Server confound.** Benign traffic almost never reaches the Edge Server; all attacks do. The model may partly learn "Internet traffic versus local-server traffic".
- **Capture point.**
  - Raw packet and byte counts partly reveal which capture point recorded a flow.
  - Both benign and attack traffic include capture points that count packets once and capture points that count them twice, so the counts are not a clean class signal. But the mix of capture points differs between classes.
  - The per-packet features reduce this effect but do not remove it.
- **Session-level labels.** Background traffic was removed by the Edge Server filter. This is a labelling step and could be imperfect.
- **Missing versus zero.** Missing numeric values cannot be told apart from zeros.
- **One flow at a time.** Floods and scans are patterns across many flows, but the detector sees one flow.
- **No benign FTP logins.** The data contains no benign FTP sessions, so `service = ftp` effectively means "attack" here.
- **Class frequencies.** Duplicate removal changes how often each class appears, so the per-class numbers are not real-world detection rates.
- **Scores.** Class scores are uncalibrated.

## 9. Left to the builder

- Code layout, module and file names, and file formats not fixed above.
- pandas or plain `sqlite3` for loading.
- Plot styling.
- Exact logging format.
- Whether the detector tool reads stored predictions or runs the model live (they must match).

## 10. Not in this design

- SHAP set-up: `TreeExplainer` on the random forest, explaining the predicted class on the probability scale. Belongs to the agent tools design. This design only guarantees that the model and feature specification allow it.
- Agent tools and harness; choosing the 20 or more evaluation cases; the agent experiments.
