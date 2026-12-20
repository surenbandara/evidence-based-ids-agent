# Part 1: The Intrusion Detection Model

This file holds everything the final report needs for Part 1 of the exercise: the data, its preparation, the choice of a random forest, and the detector's evaluation. Every number comes from the build's own output files (`artifacts/evaluator/`, `models/detector/`) or from SQL run read-only on the dataset. Section 11 shows how to recreate them.

Longer background: [the data audit](../netslab-5goran-idd-data-audit.md), [the class selection](../attack-class-selection.md), [the detector design](../detector-design.md) and [the full results](../detector-results.md).

---

## 1. Summary

- **Task:** classify one network flow (one Zeek connection record) as `benign`, `syn_flood`, `port_scan` or `ftp_bruteforce`, and return a score for each class.
- **Data:** NetsLab-5GORAN-IDD, processed flow table `Network_Dataset.db` (1,723,817 rows). Radio telemetry is not used.
- **Model:** scikit-learn random forest: 100 trees, maximum depth 20, at least 5 samples per leaf, balanced class weights. It trains in 0.97 s on a CPU, the saved file is 428 KB, and it classifies one flow in 3.9 ms.
- **Split:** leakage-limited. Copies of one connection always stay in the same split, and no (feature vector, class) pair appears in two splits.
- **Test result (11,601 de-duplicated flows):** accuracy 0.9996, macro F1 0.9996, benign false-positive rate 0.0007. 5 flows are misclassified.
- **Main caveat:** the high score does not mean the model has learned attack behaviour. Its strongest feature is the size of the client's packets. The attack tools send fixed-size packets (40 bytes for the SYN flood, 44 bytes for the port scan), and benign clients send larger ones. A single decision tree with 29 nodes scores almost the same (macro F1 0.9995).

## 2. Hypotheses and how they were tested

| | Hypothesis | Test | Outcome |
|---|---|---|---|
| H1 | A lightweight model trained on per-flow features, with no identifiers, can separate benign traffic from the three attacks. | Train a random forest. Report the required metrics on a held-out test set. | Supported: test macro F1 0.9996. |
| H2 | The near-100% scores published for this dataset are inflated by leakage, so a leakage-limited split will give lower scores. | Split by connection groups, remove repeated vectors across splits, never use SMOTE, never use IPs or the raw port. | Not supported for these four classes. The score stays near 1. The leakage is real (section 4), but these classes remain easy to separate without it. |
| H3 | A model this accurate might rest on simple artefacts rather than on attack mechanisms. | Compare with a small decision tree. Read the forest's feature importances. Measure the top feature in the raw data. | Supported: a 29-node tree matches the forest, and the top feature is a fixed packet size of the attack tools (section 8). |

## 3. Dataset

### 3.1 Version, files and sampling

| Item | Value |
|---|---|
| Dataset | NetsLab-5GORAN-IDD (Abed Zadeh et al., 2025), Kaggle `netslabdemo/netslab-5g-oran-idd`, DOI 10.34740/kaggle/ds/7416931 |
| Version | Kaggle files as last updated on 2025-08-13 19:30:34; downloaded 2026-12-13 |
| Licence | CC BY 4.0 |
| File used | `Network_Dataset.db`, table `network_data`: Zeek flow records, 1,723,817 rows, 26 columns. SHA-256 `0983276132a7f0a6271a299b616542e138f1568c1ce0a2d98b3717532e0c9864` |
| Files not used | `Lower_Layer_Data.db` (radio telemetry: its classes are confounded with the recording day); the raw `.pcap` captures; the "Legacy Version 1" folder |
| Sampling | None. Every selected row is used; rows are only cleaned, collapsed to connections and de-duplicated, with counts logged at every step |

### 3.2 Available features

The flow table holds one row per connection, built by Zeek:

| Group | Columns | Used by the detector? |
|---|---|---|
| Identifiers | `uid`, `src_ip`, `src_port`, `dst_ip`, `dst_port` | No. `dst_port` only as a range (section 5.3) |
| Connection | `proto`, `service`, `duration`, `src_bytes`, `dst_bytes`, `conn_state`, `missed_bytes`, `history`, `src_pkts`, `src_ip_bytes`, `dst_pkts`, `dst_ip_bytes`, `ip_proto` | Yes, except `ip_proto` (it repeats `proto`) |
| HTTP and file | `http_trans_depth`, `files_total_bytes`, `is_GET_mthd`, `http_status_error`, `is_file_transfered` | As per-connection summaries (section 5.2) |
| Labels | `traffic_type`, `attack_category`, `attack_type` | Never as features |

There is no timestamp and no capture-file ID, so the data cannot be split by time or by capture session.

### 3.3 Class distribution

The whole table has 15 attack types in 6 categories. Attack flows are 90.1% of all rows (dos 632,507; ddos 420,282; web 288,304; probe 183,293; benign 170,865; bruteforce 28,566).

The four classes chosen:

| Class | Source rows | Rows | Connections | ATT&CK technique |
|---|---|---|---|---|
| `benign` | `attack_type = 'benign'` | 170,865 | 52,569 | — |
| `syn_flood` | `attack_type = 'syn'` (DoS and DDoS merged), TCP, to the Edge Server | 489,834 | 489,834 | T1499.001 Endpoint DoS: OS Exhaustion Flood |
| `port_scan` | `attack_type = 'portscan_tcp'`, TCP, to the Edge Server | 77,131 | 77,131 | T1046 Network Service Discovery |
| `ftp_bruteforce` | `attack_type = 'ftp'`, TCP, to the Edge Server, port 21 | 7,233 | 7,233 | T1110.001 Brute Force: Password Guessing |

Why these three attacks:
- They come from three stages of an attack: discovery, credential access and impact.
- Each uses TCP differently, so each leaves its own trace in Zeek's `history` and `conn_state` fields, which the agent can explain.
- Each maps to one specific, citable ATT&CK technique.

Notes on the selection:
- The Edge Server address (192.168.0.10) is used only to select attack rows. It removes the background traffic recorded during attack sessions, since labels describe the capture session, not the flow. It is never a feature.
- DoS and DDoS SYN floods are merged: they differ only in the number of attacking devices, which a single flow record without IPs cannot show.
- 1,018 flows in the FTP session are refused single SYNs to port 6969. They carry no sign of password guessing, so they are left out of training and of the metrics. They form a separate hard-case pool for the agent's evaluation.

## 4. Data problems found, and what was done

| Problem (from the audit) | Effect if ignored | What was done |
|---|---|---|
| HTTP and file records were cross-joined onto connections. One connection with 180 requests and 180 files became 32,400 rows; the 170,865 benign rows are only 52,569 connections. | Some connections dominate training; the paper's top feature, `http_trans_depth`, mostly measures this error. | Collapse to one row per connection (`uid`). Replace the HTTP and file columns with per-connection summaries. |
| The same connection was recorded at up to three capture points, under different source IPs but the same ports. Some points count each packet once, others twice. | Near-copies of one connection end up in training and test. Exact-duplicate removal does not catch them. | Group the copies by (class, protocol, destination IP, destination port, source port); a whole group goes to one split. Add bytes-per-packet features, which do not change when a capture point counts packets twice. |
| Many exact duplicates (SYN 86%, port scans 89–99.7%, benign 55%). | The test set repeats the training set. | After the split, keep each (feature vector, class) pair only once, in the first split where it appears (train, then validation, then test). |
| IPs give the class away: 85–100% of most attack classes involve the Edge Server; 48 of 170,865 benign flows do. | The model learns addresses, not behaviour. | No IPs, no source port and no raw destination port in the features. |
| The authors' code applies SMOTE before the split. | Synthetic copies of training data reach the test set; this explains the published 99.99%. | No SMOTE and no synthetic rows anywhere. |

## 5. Preparation

### 5.1 Missing values

- The table has no NULLs.
- Zeek's missing marker `-` occurs only in `service` (1,162,112 rows) and `history` (4,390 rows).
  - `service = '-'` becomes its own category, `none`: Zeek could not identify the application protocol, which is itself informative.
  - `history = '-'` gives zero for every history-letter count.
- Missing numbers were already replaced by 0 by the dataset authors, so "missing" and "zero" cannot be told apart (a limitation).

### 5.2 Features (75 in total)

| Feature group | Count | Encoding |
|---|---|---|
| `duration`, `src_bytes`, `dst_bytes`, `missed_bytes`, `src_pkts`, `dst_pkts`, `src_ip_bytes`, `dst_ip_bytes` | 8 | Numeric, as stored. No scaling, since trees do not need it |
| `src_bytes_per_pkt`, `dst_bytes_per_pkt` (IP bytes ÷ packets) | 2 | Numeric |
| `dst_port_range`: well-known (< 1024), registered, dynamic, not applicable | 4 | One-hot. The raw port is never used: it names the scenario (21 for FTP) |
| `proto` | 5 | One-hot |
| `service` | 11 | One-hot |
| `conn_state` | 14 | One-hot |
| `history`: count of each Zeek history letter, kept separately for each side | 25 | Fixed alphabet, so nothing is learned from the data |
| `server_data_first`: the server sent data before the client (as in an FTP greeting) | 1 | 0 or 1 |
| HTTP and file summaries: `http_requests`, `any_get`, `any_http_error`, `any_file`, `file_bytes_max` | 5 | Per connection, never summed over the cross-joined rows |

Categorical vocabularies are learned from training rows only. A value not seen in training maps to `other`.

### 5.3 Fitted on training data only

- The one-hot vocabularies.
- The benign reference statistics used by the agent's `inspect_traffic` tool: percentiles 1, 5, 25, 50, 75, 95 and 99 of each numeric feature, and the share of each categorical value, from benign training connections only.
- Hyperparameters are chosen on the validation set. The test set is used once, for the final numbers.

### 5.4 Class imbalance

After de-duplication, training holds 49,160 SYN-flood flows and 5,065 FTP flows, a ratio of 9.7 : 1. The forest uses `class_weight="balanced"`, which weights each class by n / (4 × n_class). No oversampling and no synthetic rows.

### 5.5 Leakage-limited split

1. Group the connections by (class, protocol, destination IP, destination port, source port). This keeps every capture-point copy of a connection together, and also groups repeated attempts that reuse a source port.
2. Within each class, shuffle the groups (seed 42) and fill training to 70% of the class's connections, then validation to 85%, and put the rest in test. A group is never divided.
3. Encode the features, then keep each (feature vector, class) pair only once: in the first split where it appears, and only once within it. The test set therefore holds only (input, class) pairs the model has never seen.
4. Identical vectors under two classes are kept, as genuine ambiguity: 18 benign/SYN flood and 11 benign/port scan.

| Class | Connections (train / val / test) | After de-duplication (train / val / test) |
|---|---|---|
| benign | 36,799 / 7,887 / 7,883 | 29,547 / 5,796 / 5,951 |
| syn_flood | 342,886 / 73,478 / 73,470 | 49,160 / 4,782 / 3,226 |
| port_scan | 53,992 / 11,570 / 11,569 | 9,437 / 1,434 / 1,380 |
| ftp_bruteforce | 5,082 / 1,101 / 1,050 | 5,065 / 1,092 / 1,044 |
| **Total** | 438,759 / 94,036 / 93,972 | **93,209 / 13,104 / 11,601** |

De-duplication removes 81% of the 626,767 selected connections, mostly SYN-flood repeats (489,834 connections hold only 57,168 distinct vectors).

**Split sizes depend on the seed.** SYN-flood groups are very uneven: the largest holds 30,848 connections, and the largest 1% of groups hold 46% of all SYN-flood connections. With seeds 0–3, the SYN-flood test split holds 3,679, 3,934, 6,662 and 6,534 flows (3,226 with seed 42). Benign sizes vary much less (validation 5,717–6,139, test 5,804–5,976). The metrics below come from seed 42 only.

## 6. Why a random forest and not a deep learning model

The assignment asks for one lightweight detector, such as a random forest or a small neural network. A random forest (Breiman, 2001) was chosen for six reasons.

1. **The data is tabular.** Each flow is a short vector of mixed counts, sizes, durations and one-hot categories. On tabular data of this size, tree ensembles match or beat deep networks and need far less tuning (Grinsztajn et al., 2022; Shwartz-Ziv & Armon, 2022).
2. **There is no room for a deep model to do better.** A decision tree with 29 nodes already reaches macro F1 0.9995 on the test set, and the forest makes 5 errors in 11,601 flows. A deep model could at most remove those 5 errors, at a much higher training and inference cost. More capacity would also give it more room to memorise capture artefacts (section 8).
3. **Exact, fast explanations for the agent.** The agent's `explain_prediction` tool uses TreeSHAP, which computes exact Shapley values for tree models in polynomial time (Lundberg et al., 2020). For a neural network, SHAP values must be approximated by sampling (KernelSHAP) or by approximate back-propagation rules (DeepSHAP) (Lundberg & Lee, 2017). Exact explanations matter here, because the agent cites them as evidence.
4. **Low cost on a CPU.** The exercise is about energy-efficient investigation. The forest trains in 0.97 s on a 12-core laptop CPU, the whole 8-model grid search takes 19 s, the model file is 428 KB, and one flow is classified in 3.9 ms. No GPU is needed.
5. **Few preprocessing choices.** Trees need no feature scaling, and they are not affected by heavy-tailed byte counts or by capture points that count every packet twice. Balanced class weights handle the imbalance without synthetic data, avoiding the SMOTE leakage found in the authors' code.
6. **Reproducible.** With a fixed seed and single-threaded prediction, the stored scores and the agent's live scores are byte-identical.

The comparison with deep learning is argued, not measured: no neural network was trained. The measured comparison is between the random forest and a single decision tree, the model type used in the dataset paper (section 7.3).

### Model selection

- Fixed settings: Gini criterion, `max_features="sqrt"`, `class_weight="balanced"`, `random_state=42`.
- Grid: `n_estimators` ∈ {100, 300}, `max_depth` ∈ {None, 20}, `min_samples_leaf` ∈ {1, 5}. Choose by validation macro F1; on a tie, take the smallest model.
- All 8 settings scored the same validation macro F1, 0.9991 (to 4 decimals). The smallest was chosen: 100 trees, depth 20, 5 samples per leaf, 12,866 nodes. The largest setting has 66,186 nodes and takes 3.1 s to train, for no gain.
- Decision-tree baseline: depth ∈ {5, 10, 20, unlimited}. All scored 0.9993; depth 5 (29 nodes) was chosen.

## 7. Evaluation

Headline numbers come from the de-duplicated test set. Definitions:
- **Precision, recall and F1** are computed for each class. **Macro** values are their unweighted means, so the small FTP class counts as much as the large SYN-flood class.
- **Benign false-positive rate:** the share of benign flows predicted as any attack.

### 7.1 Random forest, test set (headline)

Accuracy **0.9996** · macro precision **0.9996** · macro recall **0.9997** · macro F1 **0.9996** · benign false-positive rate **0.0007** (4 of 5,951)

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.9998 | 0.9993 | 0.9996 | 5,951 |
| syn_flood | 0.9988 | 1.0000 | 0.9994 | 3,226 |
| port_scan | 1.0000 | 0.9993 | 0.9996 | 1,380 |
| ftp_bruteforce | 1.0000 | 1.0000 | 1.0000 | 1,044 |

Confusion matrix (rows: true class; columns: predicted class):

| true \ predicted | benign | syn_flood | port_scan | ftp_bruteforce |
|---|---|---|---|---|
| benign | 5,947 | 4 | 0 | 0 |
| syn_flood | 0 | 3,226 | 0 | 0 |
| port_scan | 1 | 0 | 1,379 | 0 |
| ftp_bruteforce | 0 | 0 | 0 | 1,044 |

![Random forest confusion matrix, test set](figures/confusion_random_forest_test.png)

The 5 errors are 4 benign flows called SYN flood and 1 port-scan flow called benign. Some of these may be among the 29 feature vectors that occur under two classes (section 5.5), which no per-flow model can separate.

### 7.2 Validation set and the test set before de-duplication

| Set | Flows | Accuracy | Macro P | Macro R | Macro F1 | Benign FPR | Errors |
|---|---|---|---|---|---|---|---|
| Validation | 13,104 | 0.9991 | 0.9990 | 0.9991 | 0.9991 | 0.0016 | 12 |
| **Test (headline)** | 11,601 | 0.9996 | 0.9996 | 0.9997 | 0.9996 | 0.0007 | 5 |
| Test before de-duplication | 93,972 | 0.9999 | 1.0000 | 0.9999 | 0.9999 | 0.0005 | 5 |

Per-class F1 on validation: benign 0.9991, SYN flood 0.9993, port scan 0.9979, FTP brute force 1.0000. The validation errors are 6 benign called SYN flood, 3 benign called port scan, 2 port scan called benign and 1 port scan called SYN flood.

The test set before de-duplication keeps every repeat, as live traffic would (a flood repeats the same flow thousands of times). It is reported as a secondary measure. Its 93,972 flows still contain only the same 5 errors, so repeats inflate the score; the de-duplicated set gives the honest number.

### 7.3 Comparison with a single decision tree

| Model | Size | Training time | Test accuracy | Test macro F1 | Benign FPR | Test errors |
|---|---|---|---|---|---|---|
| **Random forest** (100 trees, depth 20) | 12,866 nodes | 0.97 s | 0.9996 | 0.9996 | 0.0007 | 5 |
| Decision tree (depth 5) | 29 nodes | 0.32 s | 0.9994 | 0.9995 | 0.0008 | 7 |

Decision-tree per-class test F1: benign 0.9994, SYN flood 0.9992, port scan 0.9993, FTP brute force 1.0000. Its errors: 5 benign called SYN flood, 2 port scan called benign.

![Decision tree confusion matrix, test set](figures/confusion_decision_tree_test.png)

The forest is kept, even though the tree is almost as good, because:
- its averaged class scores are smoother than a tree's leaf frequencies, which helps the agent judge how confident a verdict is;
- a depth-5 tree reaches each verdict through at most 5 splits, while the forest combines 100 trees, so its explanations reflect more of the flow's values.

### 7.4 Cost

| Measure | Value |
|---|---|
| Training time of the chosen forest | 0.97 s (all cores) |
| Whole grid search (8 forests) | 19.0 s |
| Model file | 428,150 bytes |
| Prediction, one flow per call | 3.9 ms (median of 200 calls) |
| Prediction, batch | 3.6 µs per flow |
| Hardware | 12-core laptop CPU, no GPU |
| Software | Python 3.10.12, scikit-learn 1.7.2, numpy 2.2.6, pandas 2.3.3 |

Detector training is a one-time setup cost. It is reported separately from the cost of an agent investigation (Part 4).

## 8. What the model actually learned

The forest's impurity-based feature importances (computed from training data only):

| Rank | Feature | Importance |
|---|---|---|
| 1 | `src_bytes_per_pkt` | 0.147 |
| 2 | `server_data_first` | 0.081 |
| 3 | `dst_bytes_per_pkt` | 0.080 |
| 4 | `src_bytes` | 0.065 |
| 5 | `service=ftp` | 0.054 |
| 6 | `dst_bytes` | 0.051 |
| 7 | `dst_ip_bytes` | 0.045 |
| 8 | `conn_state=REJ` | 0.041 |

The top feature, client bytes per packet, measured directly on the selected rows:

| Class | 5th percentile | Median | 95th percentile |
|---|---|---|---|
| syn_flood | 40.0 | 40.0 | 40.0 |
| port_scan | 44.0 | 44.0 | 60.0 |
| ftp_bruteforce | 56.4 | 56.7 | 57.3 |
| benign (training reference) | 47.2 | 75.9 | 527.3 |

- A SYN flood packet is a bare 40-byte SYN (20-byte IP header, 20-byte TCP header, no options).
- A port-scan probe is 44 bytes: its TCP header carries one 4-byte option.
- Benign clients send larger packets, with options and payload.

**Interpretation.** The classes are separated mainly by how each attack tool builds its packets, a fixed property of hping, Nmap or Hydra in this testbed, and less by the attack's behaviour over time. Floods and scans are patterns across many flows, but the detector sees one flow at a time. A different flood tool, or one that pads its SYNs, could evade this detector. This is why:
- the detector's verdict is only one piece of evidence for the agent;
- the agent must check the traffic itself (`inspect_traffic`) and the explanation (`explain_prediction`) before it decides.

## 9. Outputs kept for the agent

The build writes two separate areas:

| Area | Contents | Read by the agent? |
|---|---|---|
| `models/detector/` | The forest (`model.joblib`; model ID = SHA-256 of the file, `80651546b8ec…`), the feature specification, the benign reference statistics | Yes |
| `artifacts/detector/` | The case store (one record per flow: an opaque `case_id`, observable fields, encoded features) and the stored predictions (predicted class, four class scores, model ID) | Yes |
| `artifacts/evaluator/` | Labels, pool tags, metrics, the data-flow log, the run record | **No.** The system's configuration refuses any path into it |

- Case IDs are assigned after a seeded shuffle, so their order says nothing about the class.
- The case store holds no label, label-derived field, `uid`, IP address or source port, and no file name reveals a class.
- Cases come from three pools:
  - the **validation flows** (13,104), the development pool used to build and tune the agent;
  - the **test flows** (11,601), used only for the final agent evaluation;
  - the **FTP port-6969 hard cases** (1,018).
- The agent's flow database (`system_db/flows.sqlite`) is built from one pool at a time and has no label, pool or IP column. Its `run_detector` tool runs the same saved model live; with single-threaded prediction, its scores equal the stored ones.

## 10. Limitations

- **Artefact-driven separation** (section 8): the score reflects packet construction by specific attack tools, so it will not carry over to other tools or networks.
- **Benign versus Edge Server confound:** all attacks target the Edge Server, while benign traffic almost never does. Even without IPs, the model may partly learn "Internet traffic versus local-server traffic".
- **Capture points:** raw packet and byte counts partly reveal which capture point recorded a flow. The per-packet features reduce this effect but do not remove it.
- **Session-level labels:** attack rows were filtered to Edge Server traffic. This removes background traffic but could be imperfect.
- **Missing versus zero:** missing numeric values were stored as 0 by the dataset authors.
- **One flow at a time:** the detector cannot see rates or patterns across flows, and the table has no timestamps.
- **No benign FTP logins** exist in the data, so `service = ftp` effectively means "attack" here.
- **Class frequencies:** de-duplication changes how often each class appears, so per-class numbers are not real-world detection rates.
- **Scores are not calibrated probabilities.** They are reported as classifier scores, not as certainty.
- **One seed:** metrics come from one split (seed 42). Split sizes vary a lot with the seed (section 5.5); metric variation across seeds was not measured.
- **No measured deep-learning baseline:** the argument for the random forest over a neural network rests on the literature and on the decision-tree result, not on a trained network.

## 11. Reproducing these numbers

```bash
./setup.sh               # Python environment, the LLM and the dataset (checks its SHA-256)
./train_model.sh         # preprocessing, split, forest, decision tree, metrics (seed 42)
```

`./train_model.sh` runs `python -m detector.build --db dataset/Network_Dataset.db --out artifacts --models models/detector --seed 42`. It is deterministic: the same seed gives the same case IDs, splits and metrics. It writes `metrics.json`, `metrics.md`, `grid_results.json`, `data_flow.json`, `run_record.json` and the confusion-matrix images to `artifacts/evaluator/`.

## References

- Abed Zadeh, F., Civciss, A., Ravihansa, V., Sandeepa, C., Liyanage, M. (2025). Descriptor: 5G Open Radio Access Network Multi-Modal Intrusion Detection Dataset (NetsLab-5GORAN-IDD). *IEEE Data Descriptions*, 2, 348–357. doi:10.1109/IEEEDATA.2025.3614167
- Breiman, L. (2001). Random Forests. *Machine Learning*, 45(1), 5–32.
- Grinsztajn, L., Oyallon, E., Varoquaux, G. (2022). Why do tree-based models still outperform deep learning on typical tabular data? *NeurIPS 2022, Datasets and Benchmarks Track*.
- Shwartz-Ziv, R., Armon, A. (2022). Tabular data: Deep learning is not all you need. *Information Fusion*, 81, 84–90.
- Lundberg, S. M., Lee, S.-I. (2017). A Unified Approach to Interpreting Model Predictions. *NeurIPS 2017*.
- Lundberg, S. M., Erion, G., Chen, H., et al. (2020). From local explanations to global understanding with explainable AI for trees. *Nature Machine Intelligence*, 2, 56–67.
- MITRE ATT&CK: T1499.001, T1046, T1110.001. <https://attack.mitre.org/>
