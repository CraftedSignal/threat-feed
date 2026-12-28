---
brief_id: brief-2026-08-llm-compromised-user-triage
event_id: brief-2026-08-llm-compromised-user-triage
revision: 4
activity_at: "2026-12-28T18:51:37Z"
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
  - revision: 4
    at: "2026-12-28T18:51:37Z"
    checksum: sha256:b19c1cbdb1ce5b920050e943c62b8b73ee2e1f7b127b2630f1a79215fca33b0c
    summary: added coverage for Elastic Stack
    changed_fields:
      - action_plan
      - content
      - lastmod
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/multiple_alerts_llm_compromised_user_triage.toml
title: 'Elastic Stack: LLM-Based Compromised User Triage Rule'
slug: 2026-08-llm-compromised-user-triage
description: Elastic introduced a higher-order detection rule that uses LLM-based analysis on aggregated security alerts to prioritize potential user account compromises.
date: "2026-08-01T01:42:24Z"
lastmod: "2026-12-28T18:46:39Z"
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
  - Product News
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
    - action: Inventory environment for Elastic Stack version requirements (9.4.0+) and available LLM connectors.
      owner: Detection Engineering
      due: 72h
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
    - action: Implement the LLM-based triage rule to reduce analyst noise and improve incident prioritization.
      owner: Detection Engineering
      addresses: User account compromise triage
      evidence: Rule provides automated assessment of compromised user status.
  gaps:
    - Rule logic aggregates alerts where alert count >= 3 and distinct rules >= 2; ensure detection pipelines meet these thresholds.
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
  - at: "2026-12-28T18:46:39Z"
    level: L1
    summary: added coverage for Elastic Stack
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/multiple_alerts_llm_compromised_user_triage.toml
---

## Overview

Elastic has released a higher-order ES|QL detection rule (ID: 3dc4e312-346b-4a10-b05f-450e1eeab91c) designed to automate the triage of suspicious user behavior. The rule aggregates security alerts by user and leverages the Elastic Inference Service with Claude Sonnet 4.6 to analyze patterns for indicators of compromise.

## Analysis Capabilities

The detection logic evaluates several factors to determine account risk, including:
- Multi-host activity potentially indicating lateral movement.
- MITRE ATT&CK tactic progression.
- Geographic anomalies derived from source IP data.
- Specific alert rule triggers associated with credential access.

The LLM provides a structured output including a verdict (True Positive, False Positive, or Suspicious), a confidence score, and a summary of the assessment.

## Recommendation

- Deploy the "LLM-Based Compromised User Triage by User" rule on Elastic Stack version 9.4.0 or later.
- Configure the required LLM connector (Claude Sonnet 4.6) within the Elastic Inference Service. The `.anthropic-claude-4.6-sonnet-completion` completion command requires Elastic Stack 9.3.0 or later.
- Monitor the `Esql.summary` and `Esql.confidence` fields in security dashboards for high-risk triage signals.
- Establish an internal process for reviewing users flagged with a confidence score > 0.9, including potential session token revocation and credential resets.
