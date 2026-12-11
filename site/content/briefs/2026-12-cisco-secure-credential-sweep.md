---
brief_id: brief-2026-12-01-cisco-secure-credential-sweep
event_id: brief-2026-12-01-cisco-secure-credential-sweep
revision: 1
activity_at: "2026-12-01T09:23:22Z"
title: 'Cisco Secure Endpoint: Credential store sweep and cleanup detection'
slug: 2026-12-cisco-secure-credential-sweep
description: This analytic detects a potential credential theft sequence involving registry and Windows Vault enumeration followed by PowerShell history deletion, identified via Cisco Secure Endpoint Behavioral Protection alerts.
date: "2026-12-01T09:23:22Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic defined in source content; requires environment-specific macro implementation.
tags:
  - credential-access
  - defense-evasion
  - windows
  - endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552.002
    technique_name: Credentials in Registry
    evidence: This analytic detects a registry and Windows Vault credential-store sweep in one process tree by correlating Cisco Secure Endpoint Behavioral Protection alerts.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1555
    technique_name: Credentials from Password Stores
    evidence: This analytic detects a registry and Windows Vault credential-store sweep in one process tree by correlating Cisco Secure Endpoint Behavioral Protection alerts.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1070.003
    technique_name: Clear Command History
    evidence: It also identifies PowerShell history deletion after the sweep when observed.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/cisco_secure_endpoint___credential_store_sweep_and_cleanup.yml
  - https://docs.amp.cisco.com/en/SecureEndpoint/Secure%20Endpoint%20User%20Guide.pdf
  - https://attack.mitre.org/techniques/T1552/002/
  - https://attack.mitre.org/techniques/T1555/
  - https://attack.mitre.org/techniques/T1070/003/
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Implement the Cisco Secure Endpoint credential sweep detection in the SIEM using the provided correlation macro.
      owner: Detection Engineering
      due: 72h
      evidence: This analytic detects a registry and Windows Vault credential-store sweep in one process tree.
  hunt_leads:
    - lead: Identify processes associated with Behavioral Protection signatures 20190125210148, 20200702150108, or 20210401012913 that occur sequentially within 600 seconds.
      technique_id: T1552.002
      data_needed:
        - Cisco Secure Endpoint Behavioral Protection Threat Detection logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The logic correlates three specific Behavioral Protection event signatures from Cisco Secure Endpoint.
  mitigation_plan:
    - priority: short_term
      action: Ensure Behavioral Protection is enabled in 'Protect' mode to automatically block detected credential access attempts.
      owner: SOC
      addresses: Credential Dumping
      evidence: In Protect mode, a Behavioral Protection response can kill or quarantine an earlier stage.
---

## Overview
This detection identifies a coordinated sequence of malicious activity within a single process tree, where an attacker performs a sweep of sensitive credential stores followed by the deletion of PowerShell command history to hinder forensic analysis. The logic correlates three specific Behavioral Protection event signatures from Cisco Secure Endpoint: registry key access, Windows Vault querying, and history cleanup.

## Impact
Observed activity may indicate an attempt to access or extract stored credentials. Note that alert triggering does not confirm successful extraction; further investigation of the process tree and audit logs is required.

## Recommendation
- Deploy the provided correlation logic within your SIEM environment to monitor for chained behavioral alerts.
- Prior to investigation, review the 'bp_data.audit' and 'bp_data.details.actions' fields in source logs to confirm whether the detected activity was successfully blocked or remediated by the endpoint protection agent.
- Investigate the specific registry keys and Vault items accessed by the process to determine if sensitive data was targeted.
- Audit the identified account and parent process to determine the legitimacy of the activity, as administrative maintenance scripts may trigger false positives.
