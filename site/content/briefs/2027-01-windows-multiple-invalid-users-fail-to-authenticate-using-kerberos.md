---
brief_id: brief-2027-01-02-windows-multiple-invalid-users-fail-to-authenticate-using-kerberos
event_id: brief-2027-01-02-windows-multiple-invalid-users-fail-to-authenticate-using-kerberos
revision: 1
activity_at: "2027-01-02T11:04:05Z"
title: 'Splunk Detection: Windows Multiple Invalid Users Fail to Authenticate Using Kerberos'
slug: 2027-01-windows-multiple-invalid-users-fail-to-authenticate-using-kerberos
description: An analytic identifies potential password spraying activity via Kerberos authentication failures involving multiple invalid domain users using EventCode 4768 and failure status 0x6.
date: "2027-01-02T11:04:05Z"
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
  validation_status: Checked against source YAML rule definition and MITRE ATT&CK reference.
tags:
  - splunk
  - detection
  - kerberos
  - password-spraying
  - active-directory
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110
    technique_name: Brute Force
    subtechnique_id: T1110.003
    subtechnique_name: Password Spraying
    evidence: The following analytic identifies a source endpoint failing to authenticate with 30 unique invalid domain users using the Kerberos protocol.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_multiple_invalid_users_fail_to_authenticate_using_kerberos.yml
  - https://attack.mitre.org/techniques/T1110/003/
rules:
  - title: Windows Multiple Invalid Users Fail To Authenticate Using Kerberos
    description: Detects a source IP address failing to authenticate with 30 unique invalid domain users using the Kerberos protocol within a 5-minute window, which may indicate a password spraying attack.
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
    - action: Enable the Advanced Security Audit policy setting Audit Kerberos Authentication Service within Account Logon on domain controllers
      owner: IT Operations
      due: 24h
      evidence: To successfully implement this search, you need to be ingesting Domain Controller and Kerberos events. The Advanced Security Audit policy setting Audit Kerberos Authentication Service within Account Logon needs to be enabled.
  hunt_leads:
    - lead: Hunt for source IP addresses generating high volumes of Kerberos authentication failures with status 0x6 across multiple unique target usernames within short time windows
      technique_id: T1110.003
      data_needed:
        - Windows Event Log Security 4768
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: The following analytic identifies a source endpoint failing to authenticate with 30 unique invalid domain users using the Kerberos protocol.
  mitigation_plan:
    - priority: short_term
      action: Deploy and tune the Splunk analytic for detecting multiple invalid users failing to authenticate using Kerberos
      owner: Detection Engineering
      addresses: T1110.003
      evidence: The following analytic identifies a source endpoint failing to authenticate with 30 unique invalid domain users using the Kerberos protocol.
  gaps:
    - Potential false positives from vulnerability scanners or misconfigured systems
---

## Overview

The source rule identifies a source endpoint failing to authenticate with 30 unique invalid domain users using the Kerberos protocol. This detection leverages Windows Security Event Code 4768, specifically looking for failure code 0x6, which indicates that the user is not found in the Kerberos database. This activity is significant as it may indicate a password spraying attack where an adversary attempts to gain initial access or elevate privileges within an Active Directory environment.

## Recommendation

Ensure that Domain Controller and Kerberos events are successfully ingested into your SIEM platform. Verify that the Advanced Security Audit policy setting "Audit Kerberos Authentication Service" within "Account Logon" is enabled on all domain controllers to populate Event Code 4768. Review endpoints or source IP addresses flagged by this behavior for potential password spraying or unauthorized scanning activity.
