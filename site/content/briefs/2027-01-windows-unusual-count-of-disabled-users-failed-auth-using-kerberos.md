---
brief_id: brief-2027-01-02-windows-unusual-count-of-disabled-users-failed-auth-using-kerberos
event_id: brief-2027-01-02-windows-unusual-count-of-disabled-users-failed-auth-using-kerberos
revision: 1
activity_at: "2027-01-02T12:07:57Z"
title: Windows Unusual Count Of Disabled Users Failed Auth Using Kerberos
slug: 2027-01-windows-unusual-count-of-disabled-users-failed-auth-using-kerberos
description: This analytic identifies a source endpoint failing to authenticate with multiple disabled domain users using the Kerberos protocol via EventCode 4768 and failure code 0x12, indicating potential password spraying targeting disabled accounts.
date: "2027-01-02T12:07:57Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Validated structure against source YAML.
tags:
  - active-directory
  - kerberos
  - password-spraying
  - detection-rule
  - windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110
    technique_name: Brute Force
    subtechnique_id: T1110.003
    subtechnique_name: Password Spraying
    evidence: This behavior is significant as it may indicate a Password Spraying attack targeting disabled accounts, potentially leading to initial access or privilege escalation.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_unusual_count_of_disabled_users_failed_auth_using_kerberos.yml
  - https://attack.mitre.org/techniques/T1110/003/
rules:
  - title: Windows Unusual Count Of Disabled Users Failed Auth Using Kerberos
    description: Detects a source IP address failing to authenticate with multiple disabled domain users using the Kerberos protocol (EventCode 4768, status 0x12), which may indicate a Password Spraying attack targeting disabled accounts.
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1110.003
    data_sources:
      - security
      - windows
      - security
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Enable Audit Kerberos Authentication Service within Account Logon in the Advanced Security Audit policy on domain controllers.
      owner: IT Operations
      due: 7d
      evidence: The Advanced Security Audit policy setting Audit Kerberos Authentication Service within Account Logon needs to be enabled.
  hunt_leads:
    - lead: Hunt for source endpoints generating an unusual volume of Kerberos authentication failures against disabled accounts using status code 0x12.
      technique_id: T1110.003
      data_needed:
        - Windows Event Log Security 4768
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: The following analytic identifies a source endpoint failing to authenticate with multiple disabled domain users using the Kerberos protocol.
  mitigation_plan:
    - priority: short_term
      action: Review and baseline systems generating Kerberos status 0x12 events to eliminate false positives from misconfigured systems or vulnerability scanners.
      owner: SOC
      addresses: T1110.003
      evidence: Possible false positive scenarios include but are not limited to vulnerability scanners, multi-user systems misconfigured systems.
  gaps:
    - Baseline standard deviation of disabled user authentication attempts per source IP needs tuning per environment.
---

## Overview

The detection analytic identifies when a source endpoint fails to authenticate with multiple disabled domain users using the Kerberos protocol. It leverages Windows Security Event Code 4768, which is generated when the Key Distribution Center issues a Kerberos Ticket Granting Ticket (TGT), and monitors for failure code `0x12` (credentials revoked). This behavior may indicate a password spraying attack targeting disabled accounts within an Active Directory environment.

## Recommendation

- Ensure Domain Controller and Kerberos event logging is enabled across the environment, specifically configuring the Advanced Security Audit policy setting `Audit Kerberos Authentication Service` within `Account Logon`.
- Review systems generating frequent Kerberos authentication failures with status `0x12` against disabled user accounts to rule out misconfigured systems or vulnerability scanners.
