# NetsLab-5GORAN-IDD: Testbed Architecture Notes

Notes on the O-RAN testbed behind the NetsLab-5GORAN-IDD dataset: what each component does, which interfaces connect them, and how traffic flows. The aim is to understand where the dataset's features come from.

**Source paper:** F. Abed Zadeh, A. Civciss, V. Ravihansa, C. Sandeepa, M. Liyanage, "Descriptor: 5G Open Radio Access Network Multi-Modal Intrusion Detection Dataset (NetsLab-5GORAN-IDD)," *IEEE Data Descriptions*, vol. 2, pp. 348–357, 2025. DOI: [10.1109/IEEEDATA.2025.3614167](https://doi.org/10.1109/IEEEDATA.2025.3614167)

**Dataset:** <https://doi.org/10.34740/kaggle/ds/7416931> (Kaggle `netslabdemo/netslab-5g-oran-idd`)
**Code:** <https://github.com/NetsLab-Demo/NetsLab-Demo-Netslab-5G-ORAN-IDD>

Figure and table numbers below refer to the paper.

---

## Summary

- **O-RU + O-DU + O-CU together make one 5G base station (gNB)**, split into three boxes.
- **The O-Cloud Edge Server is the victim.** It is a local application server that UEs reach through the 5G network, and it hosts every service that was attacked.
- **The device in the middle of Fig. 1 is almost certainly an Ethernet switch.** It is the local transport network that physically connects every box. The paper does not label it.
- **All UE traffic goes through the 5G core (UPF) first**, benign or malicious. Only after that does it split, either to the Edge Server or to the Internet.
- **The 5G core server** lets UEs join the network (authentication, IP address) and acts as the gateway for all user data.

---

## 1. Components and their roles

| Unit | What it does | In this testbed |
|---|---|---|
| **UE** | The user device | Client PC + 5G USB dongle with a SIM. One is labelled "Malicious Client PC" |
| **O-RU** | Antennas, RF, analog/digital conversion, low-PHY (FFT, cyclic prefix, beamforming). Makes no decisions | Benetel RAN550 (O-RAN 7.2x radio over Ethernet) and NI/Ettus USRP B200 (USB software-defined radio) |
| **O-DU** | Real-time processing with sub-millisecond deadlines: channel coding, modulation, **MAC scheduler** (which UE gets which resource blocks, MCS choice, HARQ retransmissions), RLC | Two OAIBOX (OpenAirInterface) DUs, one per radio. **Source of all of `Lower_Layer_Data.db`:** CQI, MCS, BLER, SNR, PHR, RI and PMI are scheduler statistics |
| **O-CU** | Non-real-time processing. CU-CP runs RRC (connection setup, handover, measurement configuration). CU-UP runs PDCP (encryption, integrity, header compression) and SDAP (maps IP flows to QoS flows). One CU serves many DUs | One CU serving both DUs. Wireshark packet capture ran here |
| **Near-RT RIC** | Control plane only. Hosts xApps on 10 ms–1 s control loops (traffic steering, handover tuning) and reads telemetry from the CU and DU over E2. **Never carries user data** | Shown as "E2 NRT-RIC" next to the CU in Fig. 1 |
| **Non-RT RIC / SMO** | Control loops slower than 1 s: policies, ML model training, rApps. The SMO (Service Management and Orchestration) configures and orchestrates everything | Not drawn separately. Katana (network slice manager), OSM (Open Source MANO) and OpenStack in the top box fill this role. The paper says the non-RT RIC set policies and triggered some attack scenarios |
| **O-Cloud** | The compute platform (servers + virtualisation such as Kubernetes/OpenStack) that hosts O-RAN functions and edge applications | Dell Precision 7920 "Edge Server", running Kubernetes |
| **5G Core (CN5G)** | Subscriber authentication, session management, user-plane gateway (see Section 6) | OAI CN5G on the "5G Core Network Server" |

Supporting tools in Fig. 1:

- **Prometheus / Grafana / Alertmanager** collect metrics, show dashboards and raise alerts through the monitoring and telemetry API.
- **GitLab** hosts code and CI/CD.

---

## 2. The O-Cloud Edge Server

It has two roles in the testbed.

1. **Edge application server (MEC).** The "Server Application" box in Fig. 1 hosts every attacked service:

   | Service on the Edge Server | Attacks against it |
   |---|---|
   | Web server + DVWA | SQL injection (Sqlmap), XSS (XSStrike), directory brute force (Gobuster), HTTP login brute force (Hydra), Slowloris |
   | SSH, FTP | Credential brute force (Hydra, Medusa) |
   | Open TCP/UDP ports | Port scans, OS fingerprinting (Nmap, Masscan, Xprobe2) |
   | Network stack in general | SYN / ACK / UDP / ICMP floods (Nping, Hping3) |
   | iPerf server | Benign controlled TCP/UDP flows |

   In real 5G deployments, edge servers sit next to the RAN so that latency-sensitive applications (AR, industrial control, video analytics) avoid a distant data centre. The same position means any UE that connects to the network can reach them, which is why the edge server is a realistic target.

2. **O-Cloud node.** It is a Kubernetes host managed by the orchestrator over the **O2** interface, shown by the "O2" label beside it in Fig. 1.

### Inconsistency about physical placement

The paper does not agree with itself about which component runs on which machine:

- The text says the Edge Server is "co-located with the near-RT RIC".
- The text also says "Located on the Edge Server, the DU forward lower layer telemetry…".
- Fig. 1 draws the DUs as separate OAIBOX units and places the RIC next to the CU.

This matters if, for example, attack load on the Edge Server shares CPU with the DU, because that would directly change the radio telemetry. The paper notes that attack rates around 1500 pps "led to instability across the testbed components". Check the GitHub repository or ask the authors before relying on a particular placement.

---

## 3. Interfaces and protocols

Interfaces drawn in Fig. 1 are marked ★.

| Interface | Between | Protocol | Carries |
|---|---|---|---|
| Uu | UE ↔ O-RU (air) | 5G NR radio | Everything the UE sends and receives |
| Open Fronthaul (split 7.2x) | O-RU ↔ O-DU | eCPRI over Ethernet (control/user plane), PTP/SyncE (timing), NETCONF/YANG (management) | Frequency-domain radio samples |
| (USB 3) | USRP B200 ↔ DU host | USB | Raw samples. Not a real O-RAN fronthaul |
| ★ F1 | O-DU ↔ O-CU | F1-C: F1AP over SCTP. F1-U: GTP-U over UDP | Signalling (F1-C), user data (F1-U) |
| E1 | CU-CP ↔ CU-UP | E1AP over SCTP | Internal to the CU, not drawn |
| ★ N2 | O-CU (CU-CP) ↔ AMF | NGAP over SCTP | UE registration, session setup signalling |
| ★ N3 | O-CU (CU-UP) ↔ UPF | GTP-U over UDP, port 2152 | User data inside a tunnel |
| N4 | SMF ↔ UPF | PFCP over UDP | Forwarding rules for the UPF |
| N6 | UPF ↔ data network | Plain IP | User data, no longer tunnelled |
| ★ E2 | Near-RT RIC ↔ CU / DU | E2AP over SCTP, with service models such as E2SM-KPM (metrics) and E2SM-RC (control) | Telemetry up, control commands down |
| A1 | Non-RT RIC ↔ Near-RT RIC | REST / JSON | Policies, ML model information |
| O1 | SMO ↔ CU / DU / RIC | NETCONF/YANG, VES events | Configuration, faults, performance data |
| ★ O2 | SMO ↔ O-Cloud | REST (O2ims / O2dms) | Infrastructure provisioning, workload deployment |
| SBI | Between 5G core functions | HTTP/2 REST | Core function-to-function calls |

F1, N2, N3, E2 and O2 are **logical** interfaces. Physically they are all IP packets crossing the same switch (Section 4).

---

## 4. The switch in the middle of Fig. 1

The black-and-red device in the centre of Fig. 1 is the **transport network switch**. Every green line in the figure (F1, N2/N3, E2, O2, monitoring) passes through it. The blue icon between the switch and the Internet cloud is a router or gateway.

The Internet link serves two purposes:

- UE traffic that leaves the 5G core toward the Internet (YouTube, web browsing)
- Management traffic: software updates, GitLab, container image pulls

---

## 5. Traffic paths

```
UE (Client PC + 5G dongle)
  │ Uu (radio)
O-RU ──fronthaul──► O-DU ──F1-U──► O-CU ──N3 (GTP-U tunnel)──► UPF (5G core)
                                                                  │ N6 (plain IP)
                                                     ┌────────────┴────────────┐
                                                Edge Server                 Internet
                                       all attacks + iPerf flows      YouTube, browsing
```

- **UE traffic never goes straight from the switch to the Internet.** It is tunnelled (GTP-U) from the CU to the **UPF in the 5G core** first. Only the UPF removes the tunnel and routes packets onward, and this includes traffic destined for the local Edge Server.
- **Benign traffic** (Table III):
  - YouTube Live and general browsing go to the Internet.
  - iPerf flows go to the Edge Server; the paper says they ran "between UEs and the Edge Server".
  - The paper does not say where file downloads went.
- **Malicious traffic** targets the Edge Server, so it ends there and does not reach the Internet. That is a consequence of its destination; the paper does not mention filtering.
- **Benign and attack traffic share the same path.** Both use the same radio, DU, CU and UPF. That explains how a flood can degrade benign users, and why radio-layer telemetry can show attacks at all.
- **DoS vs DDoS:** DoS used one UE; DDoS used two UEs attacking in parallel.

---

## 6. The 5G core network server

Without the core, a UE cannot join the network. The OAI CN5G functions:

| Function | Role |
|---|---|
| **AMF** | UE registration and mobility; talks to the CU over N2 and to the UE (NAS signalling) through it |
| **AUSF + UDM/UDR** | Authentication: verifies the SIM credentials in the 5G dongles, which are programmed for this private network |
| **SMF** | Creates the data (PDU) session, assigns the UE its IP address, programs the UPF over N4 |
| **UPF** | User-plane gateway: ends the GTP-U tunnels from the CU and routes packets to the Edge Server or the Internet. Every packet in `Network_Data.db` passed through it |
| **NRF, PCF, NSSF** | Service discovery, policy, network slice selection (related to Katana slices) |

In short, **the RAN provides radio access; the core handles identity, sessions and the gateway to data networks.**

---

## 7. Where each dataset file was captured

| File | Entries | Features | Captured at | How |
|---|---|---|---|---|
| `Network_Data.db` | ~28M packets | 23 | O-CU | Wireshark, one `.db` per attack scenario, then merged |
| `Higher_Layer_Data.db` | 1,723,817 flows | 23 | Derived from the above | Zeek `conn.log`, `http.log`, `files.log` |
| `Lower_Layer_Data.db` | ~45,244 records | 22 | O-DU → near-RT RIC | E2 telemetry probing, one record per UE per second |

All files carry a binary label (benign / attack) and the individual attack type.

---

## 8. Checks before using the data

### 8.1 GTP encapsulation in the packet data

If Wireshark captured on the CU's N3 link, each user packet carries **two IP headers**:

- outer header: CU ↔ UPF (the tunnel)
- inner header: UE ↔ Edge Server or Internet host

Check which header the `ip.src` / `ip.dst` / `ip.ttl` / `ip.len` columns in `Network_Data.db` came from. Tshark can write multi-valued fields when it decodes both.

### 8.2 RSRP may be measuring position, not attacks

RSRP and SINR depend on **where a UE sits relative to the radio**, not on what traffic it sends. Yet:

- RSRP is the top ANOVA F-score feature in the radio dataset (Fig. 10).
- A decision tree on radio telemetry alone reaches 99.94% accuracy (Table IX).

If most attack records came from the "Malicious Client PC" and most benign records from the other client, a classifier may be learning **device location rather than attack behaviour**. Before building on the radio-telemetry result:

- compare RSRP/SINR distributions per `ue_id` within each class
- evaluate with train/test splits grouped by `ue_id` (or by session)
- retrain without location-dependent features (`rsrp`, `rsrq`, `rssi`, `sinr`) and see how much accuracy drops

### 8.3 Class imbalance in the flow data

About 90% of `Higher_Layer_Data.db` flows are attack flows, because floods generate far more packets than benign traffic. The paper suggests SMOTE oversampling, undersampling the attack class, or both. The radio telemetry is more balanced because it is sampled at a fixed one-second rate regardless of traffic volume.
