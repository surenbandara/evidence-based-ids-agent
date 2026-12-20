# Investigation INV-20261220T143712Z-007

**Question:** Investigate flow case-011831. Is it benign or an attack? Justify your decision with evidence and recommend a response.

**Case:** case-011831 · **Category:** full_investigation · **Status:** incomplete · **Decision:** attack (ftp_bruteforce), severity high

## Answer
Evidence validation failed; the generated answer is an unverified draft. This flow case-011831 is classified as an attack, specifically 'ftp_bruteforce', with a high probability of being malicious. The SHAP analysis shows that the 'history' feature, indicating a sequence of packets with specific directions, is the strongest positive contributor to the prediction. The flow should be blocked to prevent further malicious activity.

**Detector:** ftp_bruteforce, score 0.9993 [EV-0006]

## Model explanation (TreeSHAP)
- **history** = ShAdDaFf, SHAP +0.2978 (towards): The 'history' feature, indicating a sequence of packets with specific directions, strongly contributes to the 'ftp_bruteforce' prediction. The SHAP value of 0.2978 suggests that this feature is a key  [EV-0008]
- **service** = ftp, SHAP +0.1278 (towards): The 'service' feature, indicating the flow uses FTP, is also a contributing factor to the prediction. However, its impact is less than the 'history' feature. [EV-0008]
- **src_bytes** = 24.0, SHAP +0.0637 (towards): The 'src_bytes' feature, indicating the number of bytes sent by the client, contributes marginally to the prediction. However, it is not as significant as the 'history' feature. [EV-0008]

## Uncertainty
- none

## Recommended response
- Block the flow using a firewall or intrusion detection system (IDS) to prevent further malicious activity. Monitor the network for similar patterns and ensure that the system is updated with the most 

## Validation
Structurally valid: no · Complete: no
- Schema: yes
- Required tools completed: 5/5
- Evidence references resolved: 4/4
- Source citations resolved: 0/0
- Structure: no
  - model_explanation[0]: cite inspection confirming the same observed feature value
  - model_explanation[1]: cite inspection confirming the same observed feature value
  - model_explanation[2]: cite inspection confirming the same observed feature value
  - definitive decision requires observed_behaviour
  - definitive decision requires scientific_justification
- Factual review: not evaluated (structural checks do not establish that claims are true)

## Resources
804.6 s, 8 model calls, 5 tool calls, 27082 tokens in / 3123 out (system prompt: cached)
