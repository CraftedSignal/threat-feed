---
brief_id: brief-2026-11-29-windows-password-spraying-detection
event_id: brief-2026-11-29-windows-password-spraying-detection
revision: 1
activity_at: "2026-11-29T02:53:47Z"
title: Windows Password Spraying Detection via Authentication Failure Analysis
slug: 2026-11-windows-password-spraying-detection
description: This detection analytic identifies potential password spraying activity by monitoring Windows Event ID 4625 for 30 or more unique failed authentication attempts originating from a single source process within a five-minute window.
date: "2026-11-29T02:53:47Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - authentication
  - password-spraying
  - active-directory
  - windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110.003
    technique_name: Password Spraying
    evidence: The following analytic detects a source process failing to authenticate with 30 unique users, indicating a potential Password Spraying attack.
    confidence_band: high
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1110.003
    technique_name: Password Spraying
    evidence: This activity is significant as it may represent an adversary attempting to gain initial access or elevate privileges within an Active Directory environment.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_multiple_users_failed_to_authenticate_from_process.yml
  - https://attack.mitre.org/techniques/T1110/003/
  - https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625
rules:
  - title: Detect Multiple User Authentication Failures from Single Process
    description: Detects potential password spraying by identifying a single process failing to authenticate against 30+ unique users within 5 minutes (Logon Type 2).
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1110.003
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Enable Audit Logon policy on domain controllers and workstations
      owner: IT Operations
      due: 48h
      evidence: How_to_implement section of source
    - action: Deploy detection logic to SIEM and tune for environment-specific false positives
      owner: Detection Engineering
      due: 72h
      evidence: Analytic search provided in source
  hunt_leads:
    - lead: Identify processes generating high volumes of 4625 events
      technique_id: T1110.003
      data_needed:
        - Windows Event ID 4625
        - TargetUserName
        - ProcessName
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Search logic in source document
---

## Overview

This detection analytic from Splunk identifies suspicious authentication patterns in Active Directory environments that may indicate password spraying. It monitors Windows Event ID 4625, specifically looking for Logon Type 2 failures where a single process attempts to authenticate against more than 30 unique users within a five-minute window. This behavior is associated with adversaries attempting to gain initial access or escalate privileges.

## Impact

If confirmed malicious, this activity can represent an adversary attempting to gain unauthorized access to an environment or elevate privileges. It may indicate a successful or ongoing password spraying campaign.

## Recommendation

Detection engineers should deploy this logic within their SIEM environment to monitor domain controllers, member servers, and workstations. Implementation requires that the Windows Advanced Security Audit policy "Audit Logon" within "Logon/Logoff" is enabled to capture Event ID 4625. Analysts should tune the detection to exclude legitimate activity, such as vulnerability scanners or misconfigured systems, which may trigger false positives.
