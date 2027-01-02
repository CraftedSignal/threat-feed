---
brief_id: brief-2027-01-02-windows-ad-short-lived-server-object
event_id: brief-2027-01-02-windows-ad-short-lived-server-object
revision: 5
activity_at: "2027-01-02T12:58:29Z"
revision_history:
  - revision: 2
    at: "2027-01-02T09:00:01Z"
    checksum: sha256:acf082754e50e0343677ddd57ab19099ec730bc50a58f3581cbe5396f28276a2
    summary: 'added detection rule: Windows Multiple Disabled Users Failed To Authenticate With Kerberos'
    changed_fields:
      - action_plan
      - affected_os
      - lastmod
      - references
      - rules
      - tags
      - ttps
      - updates
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_multiple_disabled_users_failed_to_authenticate_wth_kerberos.yml
  - revision: 3
    at: "2027-01-02T09:26:46Z"
    checksum: sha256:f10e477b155104afc32b0c3c5de512fed22ebd8df26b4b642f6a5eca78027d0e
    summary: 'added detection rule: Windows AD SID History Attribute Modified'
    changed_fields:
      - action_plan
      - lastmod
      - references
      - rules
      - tags
      - ttps
      - updates
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_ad_sid_history_attribute_modified.yml
  - revision: 4
    at: "2027-01-02T11:04:44Z"
    checksum: sha256:aa392228f8f1efe428764182c06b45cbb1b5465998a5a5618d66c3331eb71428
    summary: 'added detection rule: Windows Multiple Users Failed To Authenticate Using Kerberos'
    changed_fields:
      - action_plan
      - lastmod
      - references
      - rules
      - tags
      - updates
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_multiple_users_failed_to_authenticate_using_kerberos.yml
  - revision: 5
    at: "2027-01-02T12:58:29Z"
    checksum: sha256:b3859688176d07eea1556e58c185516abf6188c38da285f307a25245c8441e77
    summary: 'added detection rule: Windows Unusual Count Of Invalid Users Fail To Auth Using Kerberos'
    changed_fields:
      - action_plan
      - lastmod
      - references
      - rules
      - tags
      - updates
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_unusual_count_of_invalid_users_fail_to_auth_using_kerberos.yml
title: Windows Active Directory Short Lived Server Object Detection Rule
slug: 2027-01-windows-ad-short-lived-server-object
description: This detection analytic identifies the creation and quick deletion of a Domain Controller object within 30 seconds, which is indicative of a potential DCShadow attack.
date: "2027-01-02T03:00:20Z"
lastmod: "2027-01-02T12:57:58Z"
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
  validation_status: Checked against source YAML configuration and metadata.
tags:
  - active-directory
  - detection
  - dcshadow
  - windows-security-events
  - kerberos
  - password-spraying
  - persistence
  - privilege-escalation
  - windows
  - credential-access
  - endpoint
vendors:
  - Microsoft
products:
  - Active Directory
affected_os:
  - Windows
  - Windows Server
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1207
    technique_name: Rogue Domain Controller
    evidence: The following analytic identifies the creation and quick deletion of a Domain Controller (DC) object within 30 seconds in an Active Directory environment, indicative of a potential DCShadow attack.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1110
    technique_name: Brute Force
    subtechnique_id: T1110.003
    subtechnique_name: Password Spraying
    evidence: The following analytic detects a single source endpoint failing to authenticate with 30 unique disabled domain users using the Kerberos protocol within 5 minutes.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1134
    technique_name: Access Token Manipulation
    subtechnique_id: T1134.005
    subtechnique_name: SID-History Injection
    evidence: Monitoring this activity is crucial as the SID History attribute can be exploited by adversaries to inherit permissions from other accounts, potentially granting unauthorized access.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_ad_short_lived_server_object.yml
  - https://www.dcshadow.com/
  - https://attack.mitre.org/techniques/T1207/
  - https://stealthbits.com/blog/detecting-dcshadow-with-event-logs/
  - https://pentestlab.blog/2018/04/16/dcshadow/
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5137
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5141
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_multiple_disabled_users_failed_to_authenticate_wth_kerberos.yml
  - https://attack.mitre.org/techniques/T1110/003/
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_ad_sid_history_attribute_modified.yml
  - https://adsecurity.org/?p=1772
  - https://learn.microsoft.com/en-us/windows/win32/adschema/a-sidhistory?redirectedfrom=MSDN
  - https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-unsecure-sid-history-attribute
  - https://book.hacktricks.xyz/windows-hardening/active-directory-methodology/sid-history-injection
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_multiple_users_failed_to_authenticate_using_kerberos.yml
  - https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn319109(v=ws.11)
  - https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4771
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_unusual_count_of_invalid_users_fail_to_auth_using_kerberos.yml
rules:
  - title: Windows AD Server Object Creation or Deletion in Configuration Partition
    description: 'Detects the creation or deletion of a server object within the Default-First-Site-Name configuration partition, which is indicative of potential DCShadow activity where a rogue domain controller is registered. Note: Sigma cannot natively express the 30-second window transaction logic of the original analytic.'
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1207
    data_sources:
      - windows
      - security
  - title: Windows Multiple Disabled Users Failed To Authenticate With Kerberos
    description: Detects a single source endpoint failing to authenticate with 30 unique disabled domain users using the Kerberos protocol within 5 minutes, indicating potential password spraying against disabled accounts.
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1110.003
    data_sources:
      - windows
      - security
  - title: Windows AD SID History Attribute Modified
    description: Detects modifications to the SID History attribute in Active Directory by leveraging event code 5136. Monitoring this activity is crucial as the SID History attribute can be exploited by adversaries to inherit permissions from other accounts, potentially granting unauthorized access, persistence, and privilege escalation.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
      - privilege_escalation
    techniques:
      - T1134.005
    data_sources:
      - windows
      - security
  - title: Windows Multiple Users Failed To Authenticate Using Kerberos
    description: Detects a single source endpoint failing to authenticate with more than 30 unique users using the Kerberos protocol within 5 minutes. It leverages Event Code 4771 with Status 0x18, indicating wrong password attempts, which may indicate a Password Spraying attack.
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1110.003
    data_sources:
      - windows
      - security
  - title: Windows Unusual Count Of Invalid Users Fail To Auth Using Kerberos
    description: Detects a source endpoint failing to authenticate with multiple invalid domain users using the Kerberos protocol (Event ID 4768, status 0x6). This behavior may indicate a Password Spraying attack.
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1110.003
    data_sources:
      - windows
      - windows
      - security
rules_count: 5
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Ingest Windows Security Event Codes 5137 and 5141 with appropriate SACLs and DS Access auditing enabled.
      owner: SOC
      due: 48h
      evidence: To successfully implement this search, you need to be ingesting Event codes 5137 and 5141.
    - action: Enable the Advanced Security Audit policy setting Audit Kerberos Authentication Service within Account Logon on Domain Controllers.
      owner: IT Operations
      due: 24h
      evidence: To successfully implement this search, you need to be ingesting Domain Controller and Kerberos events. The Advanced Security Audit policy setting Audit Kerberos Authentication Service within Account Logon needs to be enabled.
    - action: Enable the Advanced Security Audit policy setting Audit Directory Services Changes within DS Access and create a SACL for AD objects to support Event Code 5136 ingestion.
      owner: IT Operations
      due: 7d
      evidence: To successfully implement this search, you need to be ingesting eventcode 5136. The Advanced Security Audit policy setting Audit Directory Services Changes within DS Access needs to be enabled.
    - action: Enable Audit Kerberos Authentication Service within Account Logon in Advanced Security Audit policy settings on Domain Controllers.
      owner: IT Operations
      due: 24h
      evidence: To successfully implement this search, you need to be ingesting Domain Controller and Kerberos events. The Advanced Security Audit policy setting Audit Kerberos Authentication Service within Account Logon needs to be enabled.
    - action: Enable Audit Kerberos Authentication Service policy within Account Logon to capture Event ID 4768
      owner: IT Operations
      due: 48h
      evidence: The Advanced Security Audit policy setting Audit Kerberos Authentication Service within Account Logon needs to be enabled.
  hunt_leads:
    - lead: Hunt for short-lived Domain Controller server objects created via Event Code 5137 and deleted via Event Code 5141 within a 30-second window inside the configuration naming context.
      technique_id: T1207
      data_needed:
        - Windows Event Log Security 5137
        - Windows Event Log Security 5141
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: The following analytic identifies the creation and quick deletion of a Domain Controller (DC) object within 30 seconds in an Active Directory environment, indicative of a potential DCShadow attack.
    - lead: Hunt for single source endpoints generating high volumes of Kerberos Event 4768 with failure code 0x12 against unique disabled user accounts within a 5-minute window.
      technique_id: T1110.003
      data_needed:
        - Windows Event Log Security 4768
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: The following analytic detects a single source endpoint failing to authenticate with 30 unique disabled domain users using the Kerberos protocol within 5 minutes. It leverages Windows Security Event 4768, focusing on failure code 0x12, indicating revoked credentials.
    - lead: Hunt for Active Directory attribute modifications involving sIDHistory using Windows Security Event Code 5136.
      technique_id: T1134.005
      data_needed:
        - Windows Event Log Security 5136
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: The following analytic detects modifications to the SID History attribute in Active Directory by leveraging event code 5136.
    - lead: Search for source IPs generating high volumes of Windows Event Code 4771 with Status 0x18 across more than 30 unique target user accounts in a 5-minute window.
      technique_id: T1110.003
      data_needed:
        - Windows Event Log Security 4771
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: The following analytic identifies a single source endpoint failing to authenticate with 30 unique users using the Kerberos protocol.
    - lead: Hunt for source endpoints generating a high volume of Kerberos authentication failures with status 0x6 across multiple distinct user accounts
      technique_id: T1110.003
      data_needed:
        - Windows Event Log Security 4768
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: The following analytic identifies a source endpoint failing to authenticate with multiple invalid domain users using the Kerberos protocol.
  mitigation_plan:
    - priority: short_term
      action: Tune environment-specific filters to account for administrative activity that creates and deletes server objects within short timeframes.
      owner: IT Operations
      addresses: Active Directory
      evidence: Creating and deleting a server object within 30 seconds or less is unusual but not impossible in a production environment. Filter as needed.
    - priority: short_term
      action: Configure Active Directory logging policies to capture Kerberos authentication service events for detecting password spraying.
      owner: IT Operations
      addresses: Active Directory
      evidence: The Advanced Security Audit policy setting Audit Kerberos Authentication Service within Account Logon needs to be enabled.
    - priority: short_term
      action: Monitor and audit modifications to the sIDHistory attribute to detect unauthorized permission inheritance and persistence attempts.
      owner: SOC
      addresses: Active Directory SID History Attribute Modification
      evidence: Monitoring this activity is crucial as the SID History attribute can be exploited by adversaries to inherit permissions from other accounts
    - priority: short_term
      action: Tune detection logic to account for known benign systems such as vulnerability scanners and multi-user systems.
      owner: Detection Engineering
      addresses: Active Directory password spraying behavior
      evidence: Possible false positive scenarios include but are not limited to vulnerability scanners, misconfigured systems and multi-user systems like Citrix farms.
    - priority: medium_term
      action: Implement account lockout policies and monitor for anomalous authentication patterns against Active Directory
      owner: IT Operations
      addresses: Active Directory
      evidence: Adversary attempts to gain initial access or elevate privileges via password spraying.
  gaps:
    - Potential for false positives from legitimate automated server provisioning or administrative scripts.
    - Lack of real-time event forwarding for Event 4768 from all Domain Controllers.
    - Lack of baseline SACL coverage across all domain controllers
    - Lack of baseline visibility on normal authentication failure rates per endpoint across the enterprise domain
    - Absence of audit policy on domain controllers will prevent visibility into Kerberos failure codes
updates:
  - at: "2027-01-02T08:59:32Z"
    level: L1
    summary: 'added detection rule: Windows Multiple Disabled Users Failed To Authenticate With Kerberos'
    sources:
      - splunk-escu
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_multiple_disabled_users_failed_to_authenticate_wth_kerberos.yml
  - at: "2027-01-02T09:26:15Z"
    level: L1
    summary: 'added detection rule: Windows AD SID History Attribute Modified'
    sources:
      - splunk-escu
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_ad_sid_history_attribute_modified.yml
  - at: "2027-01-02T11:04:06Z"
    level: L1
    summary: 'added detection rule: Windows Multiple Users Failed To Authenticate Using Kerberos'
    sources:
      - splunk-escu
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_multiple_users_failed_to_authenticate_using_kerberos.yml
  - at: "2027-01-02T12:57:58Z"
    level: L1
    summary: 'added detection rule: Windows Unusual Count Of Invalid Users Fail To Auth Using Kerberos'
    sources:
      - splunk-escu
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_unusual_count_of_invalid_users_fail_to_auth_using_kerberos.yml
---

## Overview

This brief covers a detection analytic published by Splunk Security Content designed to identify short-lived server objects in Active Directory environments. The analytic tracks the creation and quick deletion of a Domain Controller object within a 30-second window, leveraging Windows Security Event Codes 5137 and 5141. This activity correlates with the DCShadow technique, where an adversary with privileged access registers a rogue domain controller to perform unauthorized changes to Active Directory objects and credentials.

## Recommendation

Detection engineers should ensure that Windows Security Event Codes 5137 and 5141 are successfully ingested into their SIEM, and that the Advanced Security Audit policy setting for Audit Directory Services Changes within DS Access is enabled alongside the appropriate SACLs. Monitor for high-privileged account activity creating and deleting server container objects within the configuration naming context.
