# Knowledge corpus sources

`knowledge/passages.jsonl` holds 34 verbatim excerpts (40–150 words each) cut from the sources below by
`src/agent/corpus.py` (on branch `agent`) using the start/end markers in `knowledge/sources.json`. The system searches
these passages with BM25 (`retrieve_knowledge`); it has no internet access at run time.

Rebuild (from a checkout of branch `agent`): `PYTHONPATH=src python -m agent.corpus --sources knowledge/sources.json --raw knowledge/raw --fetch --out knowledge/passages.jsonl`
(`knowledge/raw/` is not committed; a page that changed since retrieval may need new markers).

The ATT&CK techniques T1498.001, T1499.002, T1595.001 and T1110.003 are distractors: related but not our classes,
so retrieval has to discriminate.

| Source | Organisation | URL | Retrieved | SHA-256 of downloaded file | Licence / terms | Passages |
|---|---|---|---|---|---|---|
| MITRE ATT&CK T1499.001: Endpoint Denial of Service: OS Exhaustion Flood | The MITRE Corporation | https://attack.mitre.org/techniques/T1499/001/ | 2026-12-14 | `e9933ced04180c6f…` | MITRE ATT&CK Terms of Use: reproduction and distribution permitted with attribution (The MITRE Corporation) | MITRE-T1499.001-01, MITRE-T1499.001-02 |
| MITRE ATT&CK T1046: Network Service Discovery | The MITRE Corporation | https://attack.mitre.org/techniques/T1046/ | 2026-12-14 | `3a8529205afa7d5a…` | MITRE ATT&CK Terms of Use: reproduction and distribution permitted with attribution (The MITRE Corporation) | MITRE-T1046-01, MITRE-T1046-02 |
| MITRE ATT&CK T1110.001: Brute Force: Password Guessing | The MITRE Corporation | https://attack.mitre.org/techniques/T1110/001/ | 2026-12-14 | `af5586652a302a24…` | MITRE ATT&CK Terms of Use: reproduction and distribution permitted with attribution (The MITRE Corporation) | MITRE-T1110.001-01, MITRE-T1110.001-02, MITRE-T1110.001-03 |
| MITRE ATT&CK T1498.001: Network Denial of Service: Direct Network Flood | The MITRE Corporation | https://attack.mitre.org/techniques/T1498/001/ | 2026-12-14 | `5a5ca77e45779381…` | MITRE ATT&CK Terms of Use: reproduction and distribution permitted with attribution (The MITRE Corporation) | MITRE-T1498.001-01 |
| MITRE ATT&CK T1499.002: Endpoint Denial of Service: Service Exhaustion Flood | The MITRE Corporation | https://attack.mitre.org/techniques/T1499/002/ | 2026-12-14 | `2e3a3f9890f0a94b…` | MITRE ATT&CK Terms of Use: reproduction and distribution permitted with attribution (The MITRE Corporation) | MITRE-T1499.002-01 |
| MITRE ATT&CK T1595.001: Active Scanning: Scanning IP Blocks | The MITRE Corporation | https://attack.mitre.org/techniques/T1595/001/ | 2026-12-14 | `4410fbcba53b14c4…` | MITRE ATT&CK Terms of Use: reproduction and distribution permitted with attribution (The MITRE Corporation) | MITRE-T1595.001-01 |
| MITRE ATT&CK T1110.003: Brute Force: Password Spraying | The MITRE Corporation | https://attack.mitre.org/techniques/T1110/003/ | 2026-12-14 | `08901fe84a6263f8…` | MITRE ATT&CK Terms of Use: reproduction and distribution permitted with attribution (The MITRE Corporation) | MITRE-T1110.003-01 |
| RFC 4987: TCP SYN Flooding Attacks and Common Mitigations | IETF | https://www.rfc-editor.org/rfc/rfc4987.txt | 2026-12-14 | `cde4ce998a6c9e34…` | IETF RFC; short excerpts quoted verbatim with attribution | RFC4987-01, RFC4987-02, RFC4987-03, RFC4987-04, RFC4987-05 |
| RFC 959: File Transfer Protocol (FTP) | IETF | https://www.rfc-editor.org/rfc/rfc959.txt | 2026-12-14 | `e2eb01566e64c12e…` | IETF RFC; short excerpts quoted verbatim with attribution | RFC959-01, RFC959-02, RFC959-03, RFC959-04 |
| RFC 9293: Transmission Control Protocol (TCP) | IETF | https://www.rfc-editor.org/rfc/rfc9293.txt | 2026-12-14 | `6d9ac8be4b0286f8…` | IETF RFC; short excerpts quoted verbatim with attribution | RFC9293-01, RFC9293-02, RFC9293-03, RFC9293-04 |
| RFC 791: Internet Protocol | IETF | https://www.rfc-editor.org/rfc/rfc791.txt | 2026-12-14 | `6cfb387fcecfc1b7…` | IETF RFC; short excerpts quoted verbatim with attribution | RFC791-01, RFC791-02 |
| Nmap Reference Guide: Port Scanning Techniques | Nmap Project | https://nmap.org/book/man-port-scanning-techniques.html | 2026-12-14 | `3f289b068c7dc87e…` | Nmap Network Scanning (Gordon Lyon); short excerpts quoted verbatim with attribution | NMAP-01, NMAP-02 |
| Nmap Reference Guide: Port Scanning Basics | Nmap Project | https://nmap.org/book/man-port-scanning-basics.html | 2026-12-14 | `4a27b9b5ede73404…` | Nmap Network Scanning (Gordon Lyon); short excerpts quoted verbatim with attribution | NMAP-03, NMAP-04, NMAP-05 |
| Zeek documentation: base/protocols/conn/main.zeek (conn.log fields) | The Zeek Project | https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html | 2026-12-14 | `04d570dca9584559…` | Zeek documentation (BSD licence); excerpts quoted verbatim with attribution | ZEEK-01, ZEEK-02, ZEEK-03 |

Reviewed by the author: 2026-12-17
