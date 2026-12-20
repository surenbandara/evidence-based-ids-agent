# Attack Class Selection

**My decision (2026-12-13):** the intrusion detector classifies network flows into four classes:

| Class | Taken from `Network_Dataset.db` |
|---|---|
| Benign | `attack_type = 'benign'` |
| SYN flood | `attack_type = 'syn'` (DoS and DDoS merged), flows involving the Edge Server |
| TCP port scan | `attack_type = 'portscan_tcp'`, flows involving the Edge Server |
| FTP brute force | `attack_type = 'ftp'`, flows involving the Edge Server |

This document explains why these three attack types were chosen, what each looks like in the data, and what the choice implies for preprocessing and for the agent. Data quality issues referred to below are described in [netslab-5goran-idd-data-audit.md](netslab-5goran-idd-data-audit.md).

---

## 1. Summary

| | SYN flood | TCP port scan | FTP brute force |
|---|---|---|---|
| Dataset category | DoS + DDoS | Probe | BruteForce |
| Attack stage (ATT&CK tactic) | Impact | Discovery | Credential Access |
| ATT&CK technique | T1499.001 Endpoint Denial of Service: OS Exhaustion Flood | T1046 Network Service Discovery | T1110.001 Brute Force: Password Guessing |
| Mechanism | Exhausts the server's table of half-open TCP connections | Probes many ports to learn which services are open | Repeatedly logs in with guessed passwords |
| Tools (paper) | Nping, Hping3 | Nmap, Masscan | Hydra, Medusa |
| Flows involving the Edge Server | 489,835 | 77,134 | 8,265 |
| Distinct feature vectors | 57,179 | 10,300 | 7,346 |

Benign: 170,865 rows, which are 52,569 real connections and 77,261 distinct feature vectors.

---

## 2. Reasons for the choice

### 2.1 Three different mechanisms, from three stages of an attack

The three classes cover reconnaissance (finding open services), credential access (guessing passwords) and impact (knocking the service over). Each has its own mechanism and its own ATT&CK technique. Each investigation can therefore be tied to a specific, citable description rather than a generic category such as "DoS".

### 2.2 Each uses TCP differently, so each leaves a distinct, explainable trace

All three run over TCP but use the connection very differently. Zeek's `history` and `conn_state` fields show it directly. In `history`, uppercase letters are sent by the connecting side and lowercase by the server: S = SYN, h = SYN-ACK, A = ACK, D/d = data, F/f = FIN, R/r = RST, T/t = retransmission.

| | SYN flood | TCP port scan | FTP brute force | Benign |
|---|---|---|---|---|
| Most common `history` | `Sr` 73%, `Sh` 18%, `ShR` 7% | `Sr` 89%, `SrR` 11% | `ShAdtDTaFf` 49%, `ShAdDaFf` 24% | Full HTTP, DNS and TLS sessions |
| Most common `conn_state` | REJ 73%, S1 18% | REJ 99.97% | SF 87%, REJ 12% | SF 89% |
| Destination ports | 5 (80: 55%, 123: 38%, 22: 6%, 8080) | **44,294 different ports** | 21 (FTP) 88%, 6969 12% | 65 |
| Average duration | 0.07 s | 0.013 s | 4.2 s | 31.5 s |
| Average packets (client / server) | 6.5 / 2.1 | 2.2 / 1.7 | 13.6 / 13.4 | 1,847 / 3,613 |

What each pattern means:

- **SYN flood:** connection attempts that are refused (`Sr`) or left half-open (`Sh`), hammering a few service ports.
- **Port scan:** single refused probes spread over tens of thousands of ports.
- **FTP brute force:** complete, short sessions. The server speaks first (the FTP greeting, `d` before `D`), then a few login commands and "login incorrect" replies, then the connection closes.
- **Benign:** long sessions with large transfers.

These patterns can be explained in plain language and checked against the raw values, which the assignment's "observed behaviour" requirement needs.

### 2.3 Enough real, distinct data after cleaning

All three keep thousands of distinct feature vectors after removing background traffic and duplicates (section 1). The other candidates are thinner, or harder to label correctly:

| Not chosen | Reason |
|---|---|
| ICMP flood | Zeek merges a flood into very few flows: 17 involve the Edge Server |
| SQL injection | 95 real connections (its 1,763 rows are mostly join copies) |
| XSS | 435 real connections |
| UDP port scan | 38 distinct feature vectors |
| SSH brute force | 1,826 flows involving the Edge Server; FTP gives the same mechanism with 4× the data |
| OS fingerprinting | Same tool as TCP port scan; 1,246 identical feature vectors shared with it |
| DoS vs DDoS as separate classes | Differ only in the number of attacking UEs, which one flow cannot show |

UDP flood, Slowloris, HTTP login brute force and directory brute force were also viable. They were not chosen in favour of one class per attack stage.

### 2.4 Authoritative sources exist for each

The knowledge-retrieval tool needs citable passages. Each class has an ATT&CK entry and a protocol-level reference (section 6). The assignment itself suggests T1046 for scanning.

### 2.5 Built-in hard cases for the agent

The assignment requires cases where incomplete or conflicting evidence leads to a follow-up call or an "insufficient evidence" decision. This selection provides them naturally:

- **SYN flood versus port scan.** Their refused flows (`Sr`) have the same shape:

  | Packets (client, server) | SYN flood | Port scan |
  |---|---|---|
  | (2, 2) | 150,758 | 43,071 |
  | (1, 1) | 84,079 | 25,744 |
  | Average duration | 0.19 ms | 0.18 ms |

  The two shapes are mostly the same kind of probe recorded at different capture points. 192.168.0.1 counts each packet once, giving (1, 1); the other capture points count it twice, giving (2, 2) (audit 4.2).

  Per flow, they differ mainly by destination port: a flood hits a few service ports, a scan spreads across many. A scan probe that happens to hit port 80 or 22 is genuinely ambiguous on its own.
- **FTP refused connections.** 1,016 FTP flows are refused connections to port 6969 (`Sr`, 1 packet each way). They look exactly like scan probes, and port scan and FTP share 126 identical feature vectors.
- **Small overlap with benign:** 18 identical vectors with SYN flood, 11 with port scan, 3 with FTP.

---

## 3. What the choice implies for preprocessing

To be settled in the plan:

1. **Merge DoS and DDoS SYN floods** into one SYN flood class (319,282 + 170,553 flows).
2. **Keep only flows involving the Edge Server** for the attack classes, removing background traffic.
3. **Collapse to one row per `uid`** (mainly affects benign), then remove duplicates before splitting.
4. **FTP refused flows on port 6969.** Either:
   - keep them as FTP brute force (they are attacker traffic) and document them as hard cases, or
   - restrict FTP to port 21 sessions.
5. **Destination port.** `dst_port` is the clearest per-flow separator between SYN flood and port scan, and it is behaviourally meaningful. It also lets the model memorise this testbed's service ports. A middle option is a coarse feature such as "well-known service port (< 1024) versus high port". Decide in planning and report the choice.
6. **Benign never touches the Edge Server.** All three attack classes do. Even without IP columns this is a confound and must be reported as a limitation.

---

## 4. Limitations of this selection

- **Floods and scans are multi-flow patterns, judged one flow at a time.** "Thousands of SYNs per second" or "one source probing 44,000 ports" is visible only across many flows. The flow table has no timestamps, so time-window features cannot be built from it.
- **Labels describe capture sessions.** Background removal relies on the Edge Server address, which is a labelling step, not a model feature.
- **Capture-point copies** (audit 4.2) can still put near-identical flows on both sides of a split unless they are grouped.
- **The tools are merged per class.** Nmap and Masscan, Hydra and Medusa, Hping3 and Nping cannot be told apart.

---

## 5. Expected agent behaviour per class

| Class | Evidence the agent should cite | Typical uncertainty |
|---|---|---|
| SYN flood | `history` `Sr`/`Sh`, REJ or S1, zero payload, sub-millisecond duration, service port | Could be a single scan probe to that port |
| TCP port scan | `Sr`, REJ, zero payload, unusual high port | Could be a refused SYN-flood or FTP flow |
| FTP brute force | Port 21, complete short session (SF), server greeting first, about 13 packets each way | A single failed login by a real user looks the same |
| Benign | Long session, large transfer, normal close | Background traffic inside attack captures |

---

## 6. Sources for the knowledge collection

- MITRE ATT&CK, T1499.001 Endpoint Denial of Service: OS Exhaustion Flood. <https://attack.mitre.org/techniques/T1499/001/>
- MITRE ATT&CK, T1046 Network Service Discovery. <https://attack.mitre.org/techniques/T1046/>
- MITRE ATT&CK, T1110.001 Brute Force: Password Guessing. <https://attack.mitre.org/techniques/T1110/001/>
- W. Eddy, RFC 4987, *TCP SYN Flooding Attacks and Common Mitigations*, 2007. <https://www.rfc-editor.org/rfc/rfc4987>
- J. Postel and J. Reynolds, RFC 959, *File Transfer Protocol (FTP)*, 1985. <https://www.rfc-editor.org/rfc/rfc959>
- Nmap Reference Guide, *Port Scanning Techniques*. <https://nmap.org/book/man-port-scanning-techniques.html>
- Zeek documentation, *conn.log* (meaning of `history` and `conn_state`). <https://docs.zeek.org/en/master/logs/conn.html>

---

## Appendix: numbers behind this document

All figures come from `dataset/Network_Dataset.db`. "Involving the Edge Server" means `src_ip` or `dst_ip` is 192.168.0.10. Feature vectors use the 18 non-identifier columns listed in the audit appendix.

```sql
-- Per class: rows, connections, distinct vectors, destination ports
SELECT COUNT(*), COUNT(DISTINCT uid), COUNT(DISTINCT <features>), COUNT(DISTINCT dst_port)
FROM network_data
WHERE attack_type = 'syn' AND (dst_ip = '192.168.0.10' OR src_ip = '192.168.0.10');

-- Shape of refused flows per class
SELECT src_pkts, dst_pkts, COUNT(*) FROM network_data
WHERE attack_type = 'portscan_tcp' AND history = 'Sr'
  AND (dst_ip = '192.168.0.10' OR src_ip = '192.168.0.10')
GROUP BY 1, 2 ORDER BY 3 DESC;

-- Identical vectors shared by two selected classes
SELECT COUNT(*) FROM (
  SELECT DISTINCT <features> FROM network_data WHERE <class A filter>
  INTERSECT
  SELECT DISTINCT <features> FROM network_data WHERE <class B filter>);
```
