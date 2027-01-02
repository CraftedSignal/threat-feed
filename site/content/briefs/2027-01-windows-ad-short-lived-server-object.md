---
brief_id: brief-2027-01-02-windows-ad-short-lived-server-object
event_id: brief-2027-01-02-windows-ad-short-lived-server-object
revision: 2
activity_at: "2027-01-02T09:00:01Z"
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
title: Windows Active Directory Short Lived Server Object Detection Rule
slug: 2027-01-windows-ad-short-lived-server-object
description: This detection analytic identifies the creation and quick deletion of a Domain Controller object within 30 seconds, which is indicative of a potential DCShadow attack.
date: "2027-01-02T03:00:20Z"
lastmod: "2027-01-02T08:59:32Z"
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
rules_count: 2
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
  gaps:
    - Potential for false positives from legitimate automated server provisioning or administrative scripts.
    - Lack of real-time event forwarding for Event 4768 from all Domain Controllers.
updates:
  - at: "2027-01-02T08:59:32Z"
    level: L1
    summary: 'added detection rule: Windows Multiple Disabled Users Failed To Authenticate With Kerberos'
    sources:
      - splunk-escu
    source_urls:
      - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_multiple_disabled_users_failed_to_authenticate_wth_kerberos.yml
---

## Overview

This brief covers a detection analytic published by Splunk Security Content designed to identify short-lived server objects in Active Directory environments. The analytic tracks the creation and quick deletion of a Domain Controller object within a 30-second window, leveraging Windows Security Event Codes 5137 and 5141. This activity correlates with the DCShadow technique, where an adversary with privileged access registers a rogue domain controller to perform unauthorized changes to Active Directory objects and credentials.

## Recommendation

Detection engineers should ensure that Windows Security Event Codes 5137 and 5141 are successfully ingested into their SIEM, and that the Advanced Security Audit policy setting for Audit Directory Services Changes within DS Access is enabled alongside the appropriate SACLs. Monitor for high-privileged account activity creating and deleting server container objects within the configuration naming context.
