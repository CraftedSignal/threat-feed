---
brief_id: brief-2027-01-02-windows-ad-short-lived-server-object
event_id: brief-2027-01-02-windows-ad-short-lived-server-object
revision: 1
activity_at: "2027-01-02T03:00:20Z"
title: Windows Active Directory Short Lived Server Object Detection Rule
slug: 2027-01-windows-ad-short-lived-server-object
description: This detection analytic identifies the creation and quick deletion of a Domain Controller object within 30 seconds, which is indicative of a potential DCShadow attack.
date: "2027-01-02T03:00:20Z"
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
vendors:
  - Microsoft
products:
  - Active Directory
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1207
    technique_name: Rogue Domain Controller
    evidence: The following analytic identifies the creation and quick deletion of a Domain Controller (DC) object within 30 seconds in an Active Directory environment, indicative of a potential DCShadow attack.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_ad_short_lived_server_object.yml
  - https://www.dcshadow.com/
  - https://attack.mitre.org/techniques/T1207/
  - https://stealthbits.com/blog/detecting-dcshadow-with-event-logs/
  - https://pentestlab.blog/2018/04/16/dcshadow/
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5137
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5141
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
rules_count: 1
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
  mitigation_plan:
    - priority: short_term
      action: Tune environment-specific filters to account for administrative activity that creates and deletes server objects within short timeframes.
      owner: IT Operations
      addresses: Active Directory
      evidence: Creating and deleting a server object within 30 seconds or less is unusual but not impossible in a production environment. Filter as needed.
  gaps:
    - Potential for false positives from legitimate automated server provisioning or administrative scripts.
---

## Overview

This brief covers a detection analytic published by Splunk Security Content designed to identify short-lived server objects in Active Directory environments. The analytic tracks the creation and quick deletion of a Domain Controller object within a 30-second window, leveraging Windows Security Event Codes 5137 and 5141. This activity correlates with the DCShadow technique, where an adversary with privileged access registers a rogue domain controller to perform unauthorized changes to Active Directory objects and credentials.

## Recommendation

Detection engineers should ensure that Windows Security Event Codes 5137 and 5141 are successfully ingested into their SIEM, and that the Advanced Security Audit policy setting for Audit Directory Services Changes within DS Access is enabled alongside the appropriate SACLs. Monitor for high-privileged account activity creating and deleting server container objects within the configuration naming context.
