# NetsLab-5GORAN-IDD: Data Audit

This document covers three things about the NetsLab-5GORAN-IDD dataset:

- what the downloaded data contains
- the quality problems found in it
- what the authors' published code does about those problems

It closes with the consequences for preprocessing. Audit carried out on 2026-12-13. The SQL used is in the appendix, so every number can be re-checked.

Background on the testbed and on where each file was captured is in [netslab-5goran-idd-architecture.md](netslab-5goran-idd-architecture.md).

---

## Summary

1. **Use the network flows as the main data.** The radio telemetry confounds each class with the day it was recorded (section 5). The packets are published only as raw captures (about 98 GB with the radio logs, against 211 MB for the flow table), and the chosen attacks show in how whole connections behave, which a flow record summarises and a single packet does not. The full reasoning is in the report, Appendix N.
2. **Many rows are exact duplicates** (up to 99.7% within a class). A random split puts copies of the same row in both training and test.
3. **The same traffic appears to have been recorded at several capture points**, so many flows exist two or three times.
4. **Labels describe the capture session, not the individual flow.** Every attack class contains background traffic (DNS, HTTPS to cloud hosts). In the `icmp` class, almost every row is background, because Zeek merges a whole ICMP flood into a few long flows.
5. **IP addresses give the answer away:**
   - 85–100% of most attack classes involve the Edge Server (192.168.0.10)
   - only 48 of 170,865 benign flows do

   Even after the IP columns are dropped, the model can partly learn "Internet traffic versus Edge Server traffic".
6. **The authors' GitHub code covers only the older "Legacy Version 1" data** and does not fix these problems. It applies SMOTE before the train/test split, which leaks synthetic copies of training data into the test set and explains near-100% scores.
7. **Merging Zeek's logs multiplied some connections thousands of times.** HTTP and file records were joined to connections as a cross product, so a connection with 180 requests and 180 files became 180 × 180 = 32,400 rows. The 170,865 benign rows are only 52,569 real connections, and six connections produce 62.5% of them. The paper's top feature, `http_trans_depth`, mostly measures this artefact (4.7).

---

## 1. Dataset version and files

| Item | Value |
|---|---|
| Source | Kaggle `netslabdemo/netslab-5g-oran-idd` (<https://doi.org/10.34740/kaggle/ds/7416931>) |
| Last updated on Kaggle | 2025-08-13 19:30:34 |
| Licence | CC BY 4.0 |
| Full archive | 25,101,375,790 bytes zipped; 320 files, about 146 GB extracted |
| Downloaded | 2026-12-13, individual files via `kaggle datasets download -f <file>` |

Top-level layout of the archive:

| Folder / file | Size | Contents |
|---|---|---|
| `Attack (Legacy) Version 1/` | 47.4 GB | Older captures (March 2025), used by the authors' GitHub notebooks |
| `Benign/`, `DoS/`, `DDOS/`, `Probe/`, `BruteForce/`, `Web/` | 98.1 GB in total | Raw packet captures (`.pcap`) and raw radio logs (`.txt`) per scenario |
| `Network_Dataset.db` | 210.7 MB | **Processed flow table, all classes, labelled.** Used here |
| `Network_Dataset.csv` | 227.2 MB | Assumed to be a CSV copy of the above (not downloaded, not verified) |
| `Lower_Layer_Data.db` | 5.4 MB | **Processed radio telemetry, all classes, labelled.** Used here |

The two processed files match the paper:
- `Network_Dataset.db` has the paper's `Higher_Layer_Data.db` row count (1,723,817 flows).
- `Lower_Layer_Data.db` has the paper's `Lower_Layer_Data.db` row count (45,244 records).

Local copies are in `dataset/`. The partial full-archive download (`dataset/archive.zip.part`, 8 GB of 25 GB) is not needed.

---

## 2. Schemas

### `Network_Dataset.db`, table `network_data` (1,723,817 rows, 26 columns)

These are Zeek flow records, one row per connection.

| Group | Columns |
|---|---|
| Identifiers | `uid`, `src_ip`, `src_port`, `dst_ip`, `dst_port` |
| Connection features | `proto`, `service`, `duration`, `src_bytes`, `dst_bytes`, `conn_state`, `missed_bytes`, `history`, `src_pkts`, `src_ip_bytes`, `dst_pkts`, `dst_ip_bytes`, `ip_proto` |
| HTTP / file features | `http_trans_depth`, `files_total_bytes`, `is_GET_mthd`, `http_status_error`, `is_file_transfered` (sic) |
| Labels | `traffic_type` (0 benign, 1 attack), `attack_category` (6 values), `attack_type` (15 values) |

The table has **no timestamp and no capture-file ID**, so a split by time or by capture session cannot be made from this table alone. `uid` is **not unique**: 1,723,817 rows hold only 1,604,266 distinct connections (see 4.7).

Packets and flows are separate products of the same raw captures:

```
raw capture (.pcap, one or more per scenario)
 ├── tshark ──► packet table, one row per packet (the paper's Network_Data.db, ~28M rows)
 │              not published in the current version; only legacy per-capture CSVs exist
 └── Zeek ───► conn.log  (one row per connection, key: uid)
               http.log  (one row per HTTP request, key: uid)
               files.log (one row per transferred file, key: uid)
                  └── merged on uid ──► Network_Dataset.db (this table)
```

No column links a flow row to its packets. The only link is the 5-tuple (addresses, ports, protocol) plus the flow's time window, and this table has no time. `uid` joins Zeek's own logs to each other; it does not identify packets.

### `Lower_Layer_Data.db`, table `lower_layer_data` (45,244 rows, 25 columns)

These are per-UE radio metrics, sampled once per second via E2.

| Group | Columns |
|---|---|
| Radio metrics | `dlBytes`, `dlMcs`, `dlBler`, `ulBytes`, `ulMcs`, `ulBler`, `ri`, `phr`, `pcmax`, `rsrq`, `sinr`, `rsrp`, `rssi`, `cqi`, `pucchSnr`, `puschSnr`, `pmi`, `in_sync` |
| Identifiers | `ue_id`, `timestamp` (Unix ms), `cellid`, `rnti` |
| Labels | `traffic_type`, `attack_category` (6 values), `attack_subcategory` (19 values) |

---

## 3. Class distribution

### Network flows

Column definitions:
- **Edge Server share:** the percentage of the class's flows where `src_ip` or `dst_ip` is 192.168.0.10, the attack target.
- **Duplicates:** the percentage of the class's rows whose 18 feature columns (everything except `uid`, IPs and ports) exactly repeat another row of the same type.

| attack_type | Category (flows) | Flows | Edge Server share | Duplicates |
|---|---|---|---|---|
| syn | dos 332,364; ddos 174,087 | 506,451 | 96.7% | 86.0% |
| http_flood | web | 254,314 | 100.0% | 50.4% |
| udp | dos 165,163; ddos 62,245 | 227,408 | 80.1% | 9.3% |
| tcp_ack | dos 45,220; ddos 154,084 | 199,304 | 86.5% | 74.0% |
| **benign** | benign | 170,865 | **0.03% (48 flows)** | 54.8% |
| portscan_tcp | probe | 100,000 | 77.1% | 89.4% |
| slowloris | dos 76,238; ddos 18,649 | 94,887 | 82.1% | 38.1% |
| os_fingerprinting | probe | 62,957 | 92.6% | 87.7% |
| dir_bruteforce | web | 28,566 | 100.0% | 0.3% |
| icmp | dos 13,522; ddos 11,217 | 24,739 | **0.1%** | 16.7% |
| portscan_udp | probe | 20,336 | 99.8% | 99.7% (70 distinct rows) |
| ssh | bruteforce | 14,902 | 12.3% | 16.2% |
| ftp | bruteforce | 13,664 | 60.5% | 18.2% |
| xss | web | 3,661 | 14.1% | 24.1% |
| sql_injection | web | 1,763 | 35.5% | 35.6% |

The six categories total: dos 632,507; ddos 420,282; web 288,304; probe 183,293; benign 170,865; bruteforce 28,566. Attack flows make up 90.1% of the table.

DoS and DDoS share the same five attack types. They differ only in the number of attacking UEs, which a single flow record without IP addresses cannot show.

### Radio telemetry

| Category | Rows | Subcategories (rows) |
|---|---|---|
| DDoS | 15,084 | UDP 4,458; SYN 3,568; ICMP 3,294; ACK 1,934; Slowloris 1,830 |
| Benign | 10,664 | — |
| Probe | 8,445 | OsFingerprinting 6,036; PortScan 2,409 |
| DoS | 4,721 | Slowloris 1,104; UDP 1,040; ICMP 1,037; SYN 892; ACK 648 |
| Web Attacks | 3,273 | HTTP_Bruteforce 1,098; XSS 783; SQL_Injection 752; Directory_Bruteforce 640 |
| BruteForce | 3,057 | SSH 1,666; FTP 1,391 |

---

## 4. Findings: network flows

### 4.1 Exact duplicates

Most attack types are dominated by repeated rows (table above): SYN 86%, port scans 89–99.7%, OS fingerprinting 88%. Benign is 55%.

A flood produces thousands of identical single-packet flows. With a random split, the same row lands in both training and test, and the test score measures memory rather than generalisation. This is the "duplicate leakage" the assignment asks to be limited.

### 4.2 The same traffic recorded at several capture points

Several groups of flows have almost exactly the same count from different source addresses:

| Class | Destination | Flows per source address |
|---|---|---|
| benign | 109.61.38.38 | 32,413 from each of 172.16.0.4, 172.18.139.113 and 172.31.0.134 |
| web | 192.168.0.10 | 94,669 (192.168.0.1), 94,666 (172.31.0.134), 94,665 (172.16.0.2) |
| probe | 192.168.0.10 | 51,952 (172.16.0.2), 51,919 (172.31.0.134), 51,871 (192.168.0.1) |

One ICMP flood toward the Edge Server appears as:
- a flow from 172.31.0.134 with **1,404,006** packets
- a flow from 192.168.0.1 with **702,003** packets, exactly half

The authors' legacy notebook output shows the same pattern. Consecutive rows are one connection seen from 192.168.0.1 (1 packet, 60 bytes) and from 172.31.0.134 (2 packets, 120 bytes).

**Interpretation:** the same traffic was captured on more than one interface, and on some of them each packet appears twice.

**Checked for SYN flood, TCP port scan and FTP brute force (Edge Server flows):**
- Copies of one connection keep the same source and destination ports, so they can be matched on (destination address, destination port, source port).
- They are **not** identical once IP addresses are removed:
  - Flows recorded with source 192.168.0.1 count each packet once. A refused probe there is (1, 1) packets: 25,744 of 25,750 port-scan flows.
  - Flows recorded with source 172.31.0.134 or 172.16.0.x count each packet twice, so the same probe is (2, 2) packets.
  - Durations differ by tens of microseconds.
- Benign copies behave the same way. They share ports, and 172.18.139.x counts each packet once while 172.31.0.134 and 172.16.0.x count it roughly twice. 32,930 of the 52,569 benign connections were recorded at more than one capture point.
- Exact-duplicate removal therefore misses these copies. The split has to group them instead (section 7, step 7).
- Packet and byte counts partly encode which capture point recorded a flow. Bytes per packet does not.

### 4.3 Labels describe the session, not the flow

Each label was assigned by capture session. Any background traffic during an attack capture therefore carries the attack's label. Background destinations seen across many classes include:

- local DNS lookups: 127.0.0.1 → 127.0.0.53:53
- DNS servers: 137.43.116.17 and 137.43.116.19
- HTTPS to cloud hosts: 3.74.210.117:443
- an internal service at 172.31.0.130:8080, which appears in every class including benign

Where some small classes actually go:

| Class | Real attack flows (to the Edge Server) | Largest background group |
|---|---|---|
| ssh | 1,796 to 192.168.0.10:22 | 4,248 HTTPS flows to 3.74.210.117:443 |
| xss | 501 to 192.168.0.10:80 | 500 local DNS lookups (127.0.0.53:53) |
| sql_injection | 615 to 192.168.0.10:80 | 175 to 172.31.0.130:8080 |
| icmp | 17 flows involving 192.168.0.10 | 1,591 HTTPS flows to 3.74.210.117:443 |

**ICMP in particular:** Zeek groups ICMP packets between the same two hosts into one long "connection". A whole flood therefore becomes a handful of flows, each lasting about 600 seconds and carrying up to 1.4 million packets. Only 17 of the 24,739 `icmp` rows involve the Edge Server; the other 24,722 are background traffic. A flow-level model "detecting ICMP floods" would mostly be learning the background traffic of that capture session.

### 4.4 Identifiers give the class away

- Attacks almost all involve 192.168.0.10. Benign traffic almost never does (48 flows), because it goes to Internet hosts.
- The table holds 318 distinct source and 1,391 distinct destination addresses.

`uid`, `src_ip` and `dst_ip` must not be model features. The paper drops them too. Ports still need checking, because `dst_port` partly encodes the scenario (22 for SSH, 21 for FTP, 80 for web attacks).

### 4.5 Rows that cannot be told apart

6,754 distinct feature vectors appear under **more than one** `attack_type`, covering 368,414 rows. The largest overlaps:

- OS fingerprinting with TCP port scan: 1,246 vectors (both made by Nmap)
- benign with background traffic inside attack captures, for example benign/UDP 1,174, benign/Slowloris 981, benign/SSH 903
- OS fingerprinting with SYN: 700 vectors

Most shared rows are `Sr` probes (SYN answered by RST; 289,429 rows). No detector can separate identical rows, so they suit the agent's "insufficient evidence" outcome.

After background removal, SYN flood and TCP port scan share **no** identical vectors. Their `Sr` flows still have the same shape (1–2 packets each way, about 0.18 ms) and differ mainly by destination port. See [attack-class-selection.md](attack-class-selection.md).

### 4.6 Limited benign diversity, and a benign/attack confound

- 57% of benign flows (97,239) are HTTP to one host, 109.61.38.38:80, probably the file-download scenario. Of those, 97,200 rows are **one download session**, seen from three capture points and repeated 32,400 times per copy by the merge error in 4.7.
- Benign traffic almost never reaches the Edge Server, while attacks almost always do.
  - The paper says benign iPerf flows ran between the UEs and the Edge Server. Those flows are not visible as Edge Server traffic in this table.

Even without IP columns, a model may partly learn "Internet browsing versus traffic to a local server" rather than "benign versus malicious". This needs to be stated as a limitation.

### 4.7 Cross-joined HTTP and file records

To add HTTP and file columns, the authors merged Zeek's `conn.log`, `http.log` and `files.log` on `uid`. A connection with several HTTP requests and several files came out as every request paired with every file: a cross product.

| Connection | HTTP requests | File records | Rows produced |
|---|---|---|---|
| Benign download from 109.61.38.38 (three capture-point copies, three uids) | 180 | 180 | 180 × 180 = **32,400** each, 97,200 in total |
| Benign download from 193.136.212.166 | 49 | 49 | 49 × 49 = **2,401** |

Consequences:

- **Benign is mostly copies.** 170,865 benign rows are only **52,569** distinct connections. Six connections produce 106,868 rows, 62.5% of all benign rows.
- **Other classes are barely affected:** SQL injection 1,763 rows from 1,229 connections; XSS 3,661 from 3,259; SSH 14,902 from 14,701. The flood and scan classes have one row per connection.
- **`http_trans_depth` is mostly an artefact.** Benign rows average a depth of 52 (maximum 180), while no attack class averages more than 1.4. Of the 106,879 benign rows with depth above 1, 103,927 (97%) come from those six connections. The paper ranks this feature first (Pearson r = −0.64 in Fig. 5, top ANOVA F in Fig. 6), so its top-ranked signal is largely the join error.
- **Fix:** collapse to one row per `uid` before anything else. Summarise the HTTP and file columns per connection, for example number of requests, any error status, and total file bytes. Capture-point copies have different uids, so they need separate handling (4.2).

---

## 5. Findings: radio telemetry

Each class was recorded on different days (timestamps in UTC):

| Category | Recorded |
|---|---|
| Benign | 9–15 May 2025 (most rows), plus 1 Jul 12:51–13:09 |
| Probe | 25 Jun, 14:12–17:44 |
| BruteForce | 27 Jun, 11:30–13:46 |
| DoS | 27 Jun 14:22 – 1 Jul 08:56 |
| Web Attacks | 30 Jun, 08:36–11:45 |
| DDoS | 1 Jul, 09:05–12:39 |

Consequences:

- **`timestamp`, `ue_id`, `rnti` and `cellid` identify the session.** RNTI is the identifier the base station assigns to one UE connection. All of BruteForce has a single RNTI, and Web Attacks has two, so a model given `rnti` learns which connection it was, not what the traffic did. `rnti` is filled for every row except 1,540 DoS rows. The table has 9 distinct UEs.
- **Position-dependent metrics drift between days.** RSRP, RSRQ, RSSI and SINR depend on where the UE sat, so they can identify the recording day. This may explain why RSRP is the top ANOVA feature in the paper (Fig. 10).
- **A random split leaks time.** A fair test needs a split by session or day, and even then each class is tied to its day.

---

## 6. Review of the authors' published code

Repository: <https://github.com/NetsLab-Demo/NetsLab-Demo-Netslab-5G-ORAN-IDD>, cloned to `papers/NetsLab-Demo-Netslab-5G-ORAN-IDD/` (2 commits, latest `add5de9`). It contains two Jupyter notebooks, `5G-NL-IDD-higher_layer_network_data.ipynb` and `5G-NL-IDD_radio_telemetry_analysis.ipynb`, plus two empty `.db` placeholders. The notebooks were read only, not run.

### 6.1 It covers the legacy data, not the published files

| | Authors' notebooks | Current processed files |
|---|---|---|
| Source captures | `filtered*.pcap` from `Attack (Legacy) Version 1`, March 2025 | Scenario folders, May–July 2025 |
| Flows | 204,775 (**92 benign**) | 1,723,817 (170,865 benign) |
| Radio rows | 7,237 | 45,244 |
| Classes | Benign, SYN, TCP, UDP, ICMP, PortScan | Benign + 15 attack types |
| HTTP / file features | No | Yes |

The code that built `Network_Dataset.db` and `Lower_Layer_Data.db` is not published. The paper's feature analysis (Figs. 4–11) and decision-tree results (Table IX) cannot be reproduced from this repository.

### 6.2 Their pipeline, step by step

| Step | What they did | Assessment |
|---|---|---|
| Packet filter | tshark `-Y "ip.addr == 192.168.0.10"`: kept only Edge Server traffic | Good: removes background traffic (4.3). But it left only 92 benign flows. The current files do not apply it |
| Labelling | Label taken from the capture file name | Labels describe sessions (4.3) |
| Flows | Zeek on the filtered captures | — |
| Identifiers | Dropped `src_ip`, `dst_ip` | Good (4.4) |
| Text features | `proto`, `service`, `conn_state`, `history` turned into arbitrary integer codes | The numbering is arbitrary, so ANOVA and Pearson results on these columns depend on alphabetical order |
| Missing values | Zeek's `-` replaced by 0 | Reasonable |
| Duplicates | Not handled | 4.1 and 4.2 remain |
| Imbalance | **SMOTE on the whole dataset, then a random train/test split** | Leakage, see 6.3 |
| Feature analysis | Pearson, ANOVA and mutual information computed **on the SMOTE output** | Mostly describes synthetic data |
| Scaling | One cell fits a scaler on all data, but the model cells refit it on training data only | Fine as used |
| Radio identifiers | Dropped `timestamp`, `ue_id`, `cellid`, `in_sync`; **kept `rnti`** (label-encoded) | `rnti` identifies the session (section 5) |

### 6.3 Why SMOTE before the split inflates the scores

In the binary flow experiment:

1. They had 92 real benign flows and 204,683 attack flows.
2. SMOTE generated 204,591 synthetic benign rows by interpolating between those 92 flows.
3. Only then was the data split randomly, 75% train and 25% test.

About 99.95% of the benign test rows are therefore synthetic points built from the same 92 flows the model trained on. The model is graded on near-copies of its training data. Random forest reached 99.996% accuracy.

The correct order is to split first, then oversample **only the training set** (or use class weights instead). The validation and test sets must contain only real rows.

### 6.4 Results reported in the notebooks

| Experiment | Best reported |
|---|---|
| Flows, binary (benign vs attack) | 99.996% accuracy (random forest) |
| Flows, multi-class (benign + 5 attacks) | 95.9% accuracy, macro F1 0.959 (decision tree / random forest) |
| Radio, binary | about 83–98.7% accuracy across models (a depth-2 decision tree in a parameter sweep scored 58%) |

The multi-class score is lower than the binary one. That fits 4.5: SYN, TCP and port-scan flows overlap.

---

## 7. Consequences for preprocessing

These are proposals to be settled in the planning step.

1. **Main data:** network flows. Radio telemetry only as optional, clearly caveated context.
2. **Drop identifiers:** `uid`, `src_ip`, `dst_ip`, `src_port`. Decide on `dst_port` after checking how much it encodes the scenario.
3. **Clean attack labels:** for attack classes, keep only flows that involve the Edge Server (192.168.0.10). This is a documented labelling step, and the IP is not used as a model feature. Drop the removed background flows, or keep them aside as "difficult cases" for the agent.
4. **Choose classes with enough real, distinct attack flows.** Avoid flow-level ICMP (17 real flows). Treat SSH, XSS and SQL injection carefully: after cleaning they have about 1,800, 500 and 600 flows. DoS and DoS-versus-DDoS of the same type cannot be separated per flow.
5. **Deduplicate before splitting.** First collapse to one row per `uid` (4.7). Then remove exact duplicate feature vectors, and collapse capture-point copies once 4.2 is confirmed.
6. **Split before anything is fitted.** Train, validation and test come first. Then fit encoders, scalers and the benign reference statistics on training data only, and handle imbalance with class weights or training-only oversampling.
7. **Make the split leakage-aware.** The flow table has no time or session column. At minimum, keep identical feature vectors on the same side of the split, for example by splitting groups keyed on a hash of the feature vector.
8. **Encode text features properly:** one-hot encoding, or a tree model that handles categories natively.
9. **Report the limitations:** session-level labels, the Internet-versus-Edge-Server confound, capture-point copies, and scores that will likely be lower than the paper's 99.99%.

### Open questions

- ~~Are capture-point copies identical once IP columns are removed?~~ No: one capture point counts each packet twice (4.2).
- How much do `dst_port` and `service` encode the scenario rather than the behaviour?
- Is `Network_Dataset.csv` identical to `Network_Dataset.db`?
- What is the service at 172.31.0.130:8080 that appears in every class?

---

## Appendix: SQL used

All queries run against the local SQLite files, opened read-only.

```sql
-- Class counts (network)
SELECT attack_category, attack_type, COUNT(*) FROM network_data GROUP BY 1, 2;

-- Edge Server share per attack type
SELECT attack_type, COUNT(*),
       ROUND(100.0 * SUM(dst_ip = '192.168.0.10' OR src_ip = '192.168.0.10') / COUNT(*), 1)
FROM network_data GROUP BY 1;

-- Duplicate share per attack type: rows vs distinct 18-column feature vectors
-- (features = proto, service, duration, src_bytes, dst_bytes, conn_state, missed_bytes, history,
--  src_pkts, src_ip_bytes, dst_pkts, dst_ip_bytes, ip_proto, http_trans_depth,
--  files_total_bytes, is_GET_mthd, http_status_error, is_file_transfered)
SELECT attack_type, COUNT(*), COUNT(DISTINCT <features concatenated with a separator>)
FROM network_data GROUP BY 1;

-- Feature vectors shared by more than one attack type
SELECT COUNT(*) FROM (
  SELECT <features> FROM network_data GROUP BY <features>
  HAVING COUNT(DISTINCT attack_type) > 1);

-- Which attack types share vectors (v = distinct (feature vector k, attack_type t) pairs)
SELECT a.t, b.t, COUNT(*) FROM v a JOIN v b ON a.k = b.k AND a.t < b.t GROUP BY 1, 2 ORDER BY 3 DESC;

-- Capture-point copies: flows per (category, source, destination)
SELECT attack_category, src_ip, dst_ip, COUNT(*) c FROM network_data
GROUP BY 1, 2, 3 HAVING c > 1000 ORDER BY 1, c DESC;

-- Where a class's flows go
SELECT dst_ip, dst_port, proto, service, COUNT(*) c FROM network_data
WHERE attack_type = 'icmp' GROUP BY 1, 2, 3, 4 ORDER BY c DESC LIMIT 6;

-- Rows vs distinct connections (uid) per attack type
SELECT attack_type, COUNT(*), COUNT(DISTINCT uid) FROM network_data GROUP BY 1;

-- Most-repeated connections, with request and file counts (cross-join check)
SELECT uid, COUNT(*) c, COUNT(DISTINCT http_trans_depth), COUNT(DISTINCT files_total_bytes)
FROM network_data GROUP BY uid HAVING c > 50 ORDER BY c DESC;

-- http_trans_depth by class
SELECT attack_type, AVG(http_trans_depth), MAX(http_trans_depth), AVG(http_trans_depth > 1)
FROM network_data GROUP BY 1;

-- Radio: recording period per category and UE
SELECT attack_category, ue_id, COUNT(*),
       DATETIME(MIN(timestamp) / 1000, 'unixepoch'), DATETIME(MAX(timestamp) / 1000, 'unixepoch')
FROM lower_layer_data GROUP BY 1, 2;

-- Radio: RNTI coverage per category
SELECT attack_category, COUNT(*), SUM(rnti IS NOT NULL), COUNT(DISTINCT rnti)
FROM lower_layer_data GROUP BY 1;
```
