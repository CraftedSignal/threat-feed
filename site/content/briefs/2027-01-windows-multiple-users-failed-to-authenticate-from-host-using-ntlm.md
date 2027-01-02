---
brief_id: brief-2027-01-02-windows-multiple-users-failed-to-authenticate-from-host-using-ntlm
event_id: brief-2027-01-02-windows-multiple-users-failed-to-authenticate-from-host-using-ntlm
revision: 1
activity_at: "2027-01-02T10:54:49Z"
title: Windows Multiple Users Failed To Authenticate From Host Using NTLM
slug: 2027-01-windows-multiple-users-failed-to-authenticate-from-host-using-ntlm
description: This detection analytic identifies a single source endpoint failing to authenticate with 30 unique valid users using the NTLM protocol via EventCode 4776, indicating potential password spraying activity.
date: "2027-01-02T10:54:49Z"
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
  validation_status: Checked against Splunk security content YAML structure and documentation.
tags:
  - active-directory
  - password-spraying
  - credential-access
  - ntlm
  - windows
vendors:
  - Microsoft
products:
  - Windows Active Directory
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110
    technique_name: Brute Force
    subtechnique_id: T1110.003
    subtechnique_name: Password Spraying
    evidence: This behavior is significant as it may indicate a Password Spraying attack, where an adversary attempts to gain initial access or elevate privileges.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_multiple_users_failed_to_authenticate_from_host_using_ntlm.yml
  - https://attack.mitre.org/techniques/T1110/003/
  - https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-credential-validation
  - https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4776
rules:
  - title: Windows Multiple Users Failed To Authenticate From Host Using NTLM
    description: Detects a potential NTLM password spraying attack where a single source endpoint fails to authenticate with 30 or more unique valid users using error code 0xC000006A (bad password).
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1110.003
    data_sources:
      - windows
      - security
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Enable Audit Credential Validation within Account Logon policy for Domain Controllers to capture EventCode 4776.
      owner: IT Operations
      due: 48h
      evidence: The Advanced Security Audit policy setting Audit Credential Validation within Account Logon needs to be enabled.
  enrichment_needed:
    - item: Workstation source identifiers triggering EventCode 4776 with error 0xC000006A
      owner: SOC
      reason: Determine whether activity stems from authorized vulnerability scanners, misconfigured applications, or malicious password spraying.
      evidence: Possible false positive scenarios include but are not limited to vulnerability scanners and misconfigured systems.
  hunt_leads:
    - lead: Hunt for single source endpoints generating multiple credential validation failures across more than 30 unique user accounts using NTLM authentication.
      technique_id: T1110.003
      data_needed:
        - Windows Event Log Security 4776
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: The following analytic identifies a single source endpoint failing to authenticate with 30 unique valid users using the NTLM protocol.
  mitigation_plan:
    - priority: medium_term
      action: Implement account lockout policies and monitor for anomalous NTLM authentication traffic patterns originating from internal workstations.
      owner: SOC
      addresses: T1110.003
      evidence: This behavior is significant as it may indicate a Password Spraying attack, where an adversary attempts to gain initial access or elevate privileges.
  gaps:
    - Absence of baseline tuning for authorized vulnerability assessment tools may introduce false positives.
---

## Overview

The following analytic identifies a single source endpoint failing to authenticate with 30 unique valid users using the NTLM protocol. It leverages EventCode 4776 from Domain Controller logs, focusing on error code 0xC000006A, which indicates a bad password. This behavior is significant as it may indicate a Password Spraying attack, where an adversary attempts to gain initial access or elevate privileges. If confirmed malicious, this activity could lead to unauthorized access to sensitive information or further compromise of the Active Directory environment.

## Recommendation

To successfully implement this search, you need to be ingesting Domain Controller events. The Advanced Security Audit policy setting Audit Credential Validation within Account Logon needs to be enabled. Review workstation activity where EventCode 4776 triggers with error code 0xC000006A across more than 30 unique accounts.
