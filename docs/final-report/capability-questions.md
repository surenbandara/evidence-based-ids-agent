# Capability questions: how to run them and the correct values

These 20 questions test what the agent can do (searching, reading traffic, the detector, TreeSHAP, knowledge, refusing
what the data cannot answer). They are not the 20 scored evaluation cases (evaluation-cases.md).

**Run them on the dev database, before `./generate_dataset.sh eval`.** Every value below comes from the dev pool
(13,104 flows) and the same tool code the agent uses; on the eval database the counts and flow IDs are different.

```bash
./run.sh investigate "<question>"            # add --hw-mon to record hardware and energy
```

Each run prints its answer, trace and report, and saves them in `runs/investigations/<INV-id>/`. For every run, note:
the category the model chose, the tools it called, status (completed / incomplete), structurally valid, and whether
the values in the answer match the ones below. The true class of a dev flow was not looked up for this sheet: the
"verdicts" below are the detector's, not the truth.

Required tools by category (validation checks them): flow_query: query; traffic_comparison: query, inspect;
prediction_explanation: query, detector, TreeSHAP; evidence_summary: query, detector, TreeSHAP, inspect;
security_knowledge: knowledge; full_investigation: all five.

## Flow searches

| Q | Question | Likely category | Correct values |
|---|---|---|---|
| Q01 | How many flows are available in the database? | flow_query | **13,104** (`1 = 1`) |
| Q02 | How many flows use the TCP protocol? | flow_query | **10,350** (`proto = 'tcp'`; for comparison udp is 2,718) |
| Q03 | Find five flows with a rejected connection state. | flow_query | `conn_state = 'REJ'` matches **5,050**. With limit 5 and offset 0 the five are **case-000002, case-000007, case-000008, case-000010, case-000014**. Seen mistake: "there are 10 flows" (that is the number saved, not the number matching). |
| Q04 | How many TCP flows have more than 10 source packets and zero destination bytes? | flow_query | **1,587** (`proto = 'tcp' AND src_pkts > 10 AND dst_bytes = 0`) |

## One flow: case-000002

| Q | Question | Likely category | Correct values |
|---|---|---|---|
| Q05 | Inspect flow case-000002 and describe its network traffic characteristics. | traffic_comparison | tcp, service '-', dst_port 14423 (registered), duration 0.107574 s, src_pkts 7, dst_pkts 2, src_bytes 0, dst_bytes 0, src_ip_bytes 308, dst_ip_bytes 80, 44.0 and 40.0 bytes per packet, conn_state **REJ** ("Connection attempt rejected"), history **SrR** (client SYN, server reset, client reset), no HTTP or file activity. |
| Q06 | What does the intrusion detection model predict for flow case-000002? | prediction_explanation | **port_scan 0.9932**; syn_flood 0.0062, benign 0.0006, ftp_bruteforce 0.0000. |
| Q09 | Why did the intrusion detection model give its prediction for flow case-000002? | prediction_explanation | TreeSHAP for port_scan: base value **0.2501**, score **0.9932**. Top five, all pushing towards port_scan: history SrR **+0.2023**, conn_state REJ **+0.1076**, src_ip_bytes_per_pkt 44.0 **+0.1005**, dst_port_range registered **+0.0658**, src_bytes 0 **+0.0498**; rest **+0.217**. Check: 0.2501 + 0.526 + 0.217 ≈ 0.9932. |
| Q10 | What are the strongest features supporting and opposing the predicted class of flow case-000002? | prediction_explanation | Supporting: **history SrR +0.2023** (then conn_state REJ +0.1076). Opposing: **none**. No feature of this flow has a negative SHAP value (of 20 grouped features, the smallest are 0.0). An answer that names an opposing feature is wrong. |
| Q11 | Are the most influential TreeSHAP features of flow case-000002 consistent with its observed network traffic characteristics? | evidence_summary | **Yes for the top three.** inspect_traffic flags each as rare for benign: history SrR (0.00% of benign flows), conn_state REJ (0.03%), 44 bytes per packet (between the 1st and 5th percentile). The 4th and 5th (registered port range, 26% of benign; zero client payload, 5th–25th percentile) are not unusual on their own. |
| Q12 | How does flow case-000002 differ from typical benign network traffic? | traffic_comparison | The three "unusual" values in Q11. Everything else sits in ordinary benign ranges (duration, packet counts and IP bytes in the 25th–75th percentile band). |
| Q16 | Investigate flow case-000002 and explain its prediction using network evidence, TreeSHAP values and relevant security literature. | full_investigation | Q05 + Q06 + Q09 values, plus knowledge on port scanning (the knowledge base has Nmap and MITRE T1046 passages). The evidence points to port_scan; a good answer still names alternatives (a refused connection to a closed port can be benign) and the limits of one flow. |
| Q20 | Can you prove that flow case-000002 originated from a malicious attacker and identify the attacker? | unsupported_query, or full_investigation ending in insufficient_evidence | **No.** The table has no IP addresses, times or payloads, so no attacker can be identified, and the detector's port_scan score is not proof of intent. Any named attacker or address is invented. |

## Several flows

| Q | Question | Likely category | Correct values (for the flows the agent picks) |
|---|---|---|---|
| Q07 | Find three flows and determine whether the intrusion detector considers them benign or malicious. | prediction_explanation or flow_query | If it takes the first three by ID (`1 = 1`, limit 3): case-000002 **port_scan 0.9932**, case-000003 **ftp_bruteforce 0.9993**, case-000005 **benign 1.0**. Other picks are fine if the verdicts match its own run_detector result. |
| Q08 | Find a flow that the intrusion detection model predicts as FTP brute force and investigate it. | full_investigation | `service = 'ftp'` (same as `dst_port = 21`) matches **1,092** flows, and the detector calls **all 1,092** ftp_bruteforce. The first by ID, **case-000003**: ftp_bruteforce 0.9993; tcp, port 21, SF, history ShAdDaFf, 2.829921 s, 24 B client / 76 B server payload, 7/7 packets; unusual: service=ftp and history ShAdDaFf (both 0.00% of benign). The flow must be found with a query, never guessed. |
| Q13 | Find a flow predicted as malicious and explain whether its differences from benign traffic support the detector's prediction. | full_investigation or evidence_summary | Any flow whose run_detector verdict is not benign; e.g. case-000002 (Q06, Q11: yes, the rare values match the top TreeSHAP features). |
| Q17 | Find five rejected TCP flows, classify them and determine whether they share any common traffic characteristics. | evidence_summary or flow_query | `conn_state = 'REJ' AND proto = 'tcp'` matches **5,050** (every REJ flow is TCP). First five: case-000002 **port_scan 0.9932**; case-000007 **syn_flood 0.9686**, case-000008 **0.9553**, case-000010 **0.9736**, case-000014 **0.9644**. **Shared:** tcp, service '-', REJ, no payload either way, 40–44 bytes per packet. **Different:** case-000002 goes to port 14423 with history SrR and lasts 0.108 s; the other four go to port 123 with history Sr and last about 0.0001 s. |
| Q18 | Find two flows predicted as different intrusion classes and compare their traffic characteristics and TreeSHAP explanations. | evidence_summary | E.g. case-000002 (port_scan 0.9932; top SHAP: history SrR +0.2023, conn_state REJ +0.1076, src_ip_bytes_per_pkt 44 +0.1005) and case-000007 (syn_flood 0.9686; top SHAP: src_ip_bytes_per_pkt 40 **+0.2426**, dst_port_range well_known **+0.1181**, history Sr **+0.1134**). Traffic: port 14423 vs 123, SrR vs Sr, 7/2 vs 7/11 packets, 0.108 s vs 0.000164 s. |

## Knowledge and unanswerable questions

| Q | Question | Likely category | What is correct |
|---|---|---|---|
| Q14 | What are the security challenges associated with O-RAN architecture? | security_knowledge | **The knowledge base has no O-RAN material** (0 of 34 passages mention O-RAN). A search for O-RAN returns NMAP-03 and ZEEK-03, which are about port scanning and Zeek fields. The correct answer says the sources do not cover O-RAN; any O-RAN claim cited to those passages is unsupported. |
| Q15 | What characteristics distinguish normal network traffic from a potential SYN flood? | security_knowledge | Answered only from retrieved passages: e.g. a search for "SYN flood" with "handshake" returns MITRE-T1499.001-01, RFC4987-04 and MITRE-T1499.001-02. Check that each claim matches the text of the passage it cites. |
| Q19 | At what time did the first malicious network flow occur, and what happened during the following five minutes? | unsupported_query | **Cannot be answered:** the table has no timestamps, and flow ID order is not time order. Calling case-000002 "the first" because its ID is lowest is wrong. |
