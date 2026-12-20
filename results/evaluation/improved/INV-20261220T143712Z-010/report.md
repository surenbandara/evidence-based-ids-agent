# Investigation INV-20261220T143712Z-010

**Question:** Investigate flow case-008353. Is it benign or an attack? Justify your decision with evidence and recommend a response.

**Case:** case-008353 · **Category:** full_investigation · **Status:** incomplete · **Decision:** attack (ftp_bruteforce), severity high

## Answer
Evidence validation failed; the generated answer is an unverified draft. The flow case-008353 is classified as an attack, specifically a brute force attack on the FTP service. The 'history' pattern 'ShAdtDTafFr' is the strongest indicator of an attack, with a high confidence score of 0.8492. The model predicts this as an 'ftp_bruteforce' attack, and the evidence supports this classification. The recommended response is to monitor the network for similar patterns and strengthen authentication mechanisms to prevent such attacks.

**Detector:** ftp_bruteforce, score 0.8492 [EV-0006] [EV-0008]

## Observed behaviour
- The flow has a 'history' of 'ShAdtDTafFr', which is a pattern indicating an attack [EV-0004]
- The flow uses 'ftp' as the service [EV-0004]
- The flow has a 'dst_port_range' of 'well_known' [EV-0004]

## Model explanation (TreeSHAP)
- **history** = ShAdtDTafFr, SHAP +0.2775 (towards): The 'history' feature is the strongest positive feature, indicating that the flow's history is a key indicator of an attack [EV-0008]
- **service** = ftp, SHAP +0.1196 (towards): The 'service' feature is a significant contributor to the model's prediction [EV-0008]

## Scientific justification
- The model predicts 'ftp_bruteforce' with a high score of 0.8492 [EV-0006]
- The 'history' feature has a SHAP value of 0.2775, indicating a strong positive influence on the prediction [EV-0008]
- The 'service' feature being 'ftp' is a known target for brute force attacks [EV-0010]

## Uncertainty
- none

## Recommended response
- Monitor the network for similar patterns and implement stronger authentication mechanisms to prevent brute force attacks.

## Limitations
- The model's prediction is based on the provided data and may not account for all possible attack vectors

## Missing evidence
- The data on the 'src_ip_bytes_per_pkt' and 'dst_ip_bytes_per_pkt' values is not provided in the flow details

## Validation
Structurally valid: no · Complete: no
- Schema: yes
- Required tools completed: 5/5
- Evidence references resolved: 10/10
- Source citations resolved: 0/0
- Structure: no
  - model_explanation[0]: cite inspection confirming the same observed feature value
  - model_explanation[1]: cite inspection confirming the same observed feature value
  - assessment.scientific_justification[0] cites no passage
  - assessment.scientific_justification[1] cites no passage
  - assessment.scientific_justification[2] cites no passage
- Factual review: not evaluated (structural checks do not establish that claims are true)

## Resources
473.2 s, 6 model calls, 5 tool calls, 19362 tokens in / 1574 out (system prompt: cached)
