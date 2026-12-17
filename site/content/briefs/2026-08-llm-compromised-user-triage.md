---
brief_id: brief-2026-08-llm-compromised-user-triage
event_id: brief-2026-08-llm-compromised-user-triage
revision: 3
activity_at: "2026-12-17T11:03:04Z"
revision_history:
  - revision: 2
    at: "2026-12-15T18:12:17Z"
    checksum: sha256:ff2239141e0308156a288e76ff9392f975bede2b6d8f059bee4becbb250fbd98
    summary: added coverage for Elastic Stack (9.4.0+)
    changed_fields:
      - action_plan
      - affected_products
      - content
      - exploitation_evidence
      - lastmod
      - qa_status
      - source_assessment
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/multiple_alerts_llm_compromised_user_triage.toml
  - revision: 3
    at: "2026-12-17T11:03:04Z"
    checksum: sha256:cf6f1da615befde8fbca3e7bf8bad41096688dd85f6421eae3b3638909acbf71
    summary: OS linux; OS macos; OS windows
    changed_fields:
      - affected_os
      - affected_products
      - lastmod
      - references
      - ttps
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/command_and_control_curl_activity_llm_triage.toml
title: 'Elastic Stack: LLM-based compromised user triage rule'
slug: 2026-08-llm-compromised-user-triage
description: Elastic has introduced a higher-order detection rule that uses LLM analysis to correlate multiple security alerts for a single user to identify potential account compromise.
date: "2026-08-01T01:42:24Z"
lastmod: "2026-12-17T10:57:44Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Reviewed against official Elastic detection rule source
tags:
  - identity-compromise
  - llm-security
  - detection-engineering
  - automated-triage
  - Identity
  - Threat Detection
  - LLM
  - Identity and Access Audit
vendors:
  - Elastic
products:
  - Elastic Defend
  - Elastic Security
  - Elastic Stack
  - Elastic Stack (9.4.0+)
product_versions:
  - product: Elastic Stack
    range: 9.3.0
affected_os:
  - Linux
  - macOS
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1078
    technique_name: Valid Accounts
    evidence: The rule assesses patterns indicative of credential theft or unauthorized access.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110
    technique_name: Brute Force
    evidence: The rule triggers on alert patterns that suggest credential theft or unauthorized access.
    confidence_band: med
  - tactic_id: TA0008
    tactic_name: Lateral Movement
    technique_id: T1021
    technique_name: Remote Services
    evidence: The rule evaluates alert patterns for multi-host activity suggesting lateral movement.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: The rule triages activity for ingress tool transfers.
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1048
    technique_name: Exfiltration Over Alternative Protocol
    evidence: The rule identifies potential data exfiltration to untrusted hosts.
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1005
    technique_name: Data from Local System
    evidence: The rule monitors curl processes that may involve uploading local data.
references:
  - https://www.elastic.co/docs/reference/query-languages/esql/esql-commands#esql-completion
  - https://www.elastic.co/security-labs/elastic-advances-llm-security
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/multiple_alerts_llm_compromised_user_triage.toml
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/command_and_control_curl_activity_llm_triage.toml
  - https://www.elastic.co/security-labs/beyond-behaviors-ai-augmented-detection-engineering-with-esql-completion
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy and tune the LLM-based triage rule in the Elastic Security environment.
      owner: Detection Engineering
      due: 7d
      evidence: Rule ID 3dc4e312-346b-4a10-b05f-450e1eeab91c
  hunt_leads:
    - lead: Investigate users with alerts spanning multiple hosts, even if they do not meet the 3-alert threshold of the automated rule.
      technique_id: T1021
      data_needed:
        - Authentication logs
        - Kibana alert telemetry
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Multi-host activity is flagged as a high-value indicator for lateral movement.
  mitigation_plan:
    - priority: short_term
      action: Review OAuth tokens and API keys for users flagged by the LLM triage rule.
      owner: SOC
      addresses: Compromised credential persistence
      evidence: Detection rule investigation guide
updates:
  - at: "2026-09-19T13:16:30Z"
    level: L1
    summary: new product
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/multiple_alerts_llm_compromised_user_triage.toml
  - at: "2026-10-01T20:07:04Z"
    level: L1
    summary: new product
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/multiple_alerts_llm_compromised_user_triage.toml
  - at: "2026-12-15T18:11:50Z"
    level: L2
    summary: added coverage for Elastic Stack (9.4.0+)
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/multiple_alerts_llm_compromised_user_triage.toml
  - at: "2026-12-17T10:57:44Z"
    level: L1
    summary: OS linux; OS macos; OS windows
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/command_and_control_curl_activity_llm_triage.toml
---

## Overview

Elastic has released a new higher-order detection rule (Rule ID 3dc4e312-346b-4a10-b05f-450e1eeab91c) designed to automate the triage of suspicious user behavior. The rule uses ES|QL and the Elastic Inference Service (defaulting to Claude Sonnet 4.6) to analyze correlated alerts for a single user across multiple hosts and data sources. It evaluates indicators such as MITRE ATT&CK tactic progression, geographic anomalies, and multi-host activity to assign a verdict and confidence score, helping SOC teams prioritize potential credential theft or unauthorized access.

## Impact

The rule assists in identifying account compromise by aggregating disparate alerts into a summarized finding. It is designed to flag activity indicative of lateral movement or unauthorized credential use. The rule specifically filters for users with 3 to 50 alerts across at least two distinct rule types.

## Recommendation

- Deploy this rule in environments running Elastic Stack 9.4.0 or later with appropriate Elastic Inference Service configurations.
- For high-confidence alerts (>0.9), consider immediate account suspension, password resets, and MFA re-enrollment.
- Review the `Esql.summary` and `Esql.confidence` fields provided by the LLM output to evaluate the rationale for the flag.
- Conduct follow-up investigations by correlating alert data with HR systems, directory logs, and recent authentication patterns.
