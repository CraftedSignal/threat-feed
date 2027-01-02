---
brief_id: brief-2027-01-02-windows-unusual-count-of-users-failed-to-auth-using-kerberos
event_id: brief-2027-01-02-windows-unusual-count-of-users-failed-to-auth-using-kerberos
revision: 1
activity_at: "2027-01-02T13:18:35Z"
title: Splunk Detection Analytic for Kerberos Password Spraying via Windows Event 4771
slug: 2027-01-windows-unusual-count-of-users-failed-to-auth-using-kerberos
description: This detection analytic identifies a source endpoint failing to authenticate multiple valid users using the Kerberos protocol, potentially indicating a Password Spraying attack.
date: "2027-01-02T13:18:35Z"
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
  validation_status: Checked against the provided Splunk detection YAML source content.
tags:
  - active-directory
  - kerberos
  - password-spraying
  - detection
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110
    technique_name: Brute Force
    subtechnique_id: T1110.003
    subtechnique_name: Password Spraying
    evidence: The following analytic identifies a source endpoint failing to authenticate multiple valid users using the Kerberos protocol, potentially indicating a Password Spraying attack.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_unusual_count_of_users_failed_to_auth_using_kerberos.yml
  - https://attack.mitre.org/techniques/T1110/003/
  - https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn319109(v=ws.11)
  - https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4771
rules:
  - title: Windows Unusual Count Of Users Failed To Auth Using Kerberos
    description: Detects multiple Kerberos pre-authentication failures (Event 4771, Status 0x18) indicating potential Password Spraying attacks against Active Directory.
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
    - action: Enable Audit Kerberos Authentication Service within Account Logon policy settings on Domain Controllers.
      owner: IT Operations
      due: 48h
      evidence: The Advanced Security Audit policy setting Audit Kerberos Authentication Service within Account Logon needs to be enabled.
  hunt_leads:
    - lead: Hunt for source IP addresses failing Kerberos authentication against an unusually high number of unique user accounts within 5-minute buckets.
      technique_id: T1110.003
      data_needed:
        - Windows Event Log Security 4771
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: This detection uses statistical analysis, specifically the 3-sigma rule, to identify unusual authentication failures.
  mitigation_plan:
    - priority: short_term
      action: Deploy the Splunk analytic to monitor Windows Event 4771 for potential Kerberos password spraying.
      owner: Detection Engineering
      addresses: T1110.003
      evidence: The following analytic identifies a source endpoint failing to authenticate multiple valid users using the Kerberos protocol, potentially indicating a Password Spraying attack.
  gaps:
    - Environment lacks tuned baseline for expected failure rates in multi-user environments such as Citrix farms.
---

## Overview

The security content analytic identifies a source endpoint failing to authenticate multiple valid users using the Kerberos protocol, which may indicate a password spraying attack. The detection leverages Windows Event 4771, generated when the Key Distribution Center fails to issue a Kerberos Ticket Granting Ticket due to a wrong password indicated by failure code 0x18. It uses statistical analysis via the three-sigma rule to identify unusual authentication failures originating from an IP address.

## Recommendation

Ingest Domain Controller and Kerberos security events, and enable the Advanced Security Audit policy setting for Audit Kerberos Authentication Service within Account Logon.

Review endpoints generating high volumes of Windows Event 4771 with status 0x18 across multiple unique user accounts to distinguish malicious password spraying from misconfigured systems, vulnerability scanners, or multi-user Citrix environments.
