---
brief_id: brief-2027-01-02-elevated-group-discovery-with-wmic
event_id: brief-2027-01-02-elevated-group-discovery-with-wmic
revision: 1
activity_at: "2027-01-02T06:09:19Z"
title: Elevated Group Discovery With Wmic
slug: 2027-01-elevated-group-discovery-with-wmic
description: This detection analytic identifies the execution of wmic.exe querying the LDAP namespace for privileged Active Directory groups such as Domain Admins or Enterprise Admins, which indicates potential reconnaissance and group discovery activity.
date: "2027-01-02T06:09:19Z"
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
  validation_status: Checked against Splunk security_content YAML schema and metadata.
tags:
  - discovery
  - wmic
  - active-directory
  - splunk-detection
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1069
    technique_name: Permission Groups Discovery
    subtechnique_id: T1069.002
    subtechnique_name: Domain Groups
    evidence: The following analytic detects the execution of `wmic.exe` with command-line arguments querying specific elevated domain groups.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/elevated_group_discovery_with_wmic.yml
  - https://attack.mitre.org/techniques/T1069/002/
  - https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory
  - https://adsecurity.org/?p=3658
rules:
  - title: Elevated Group Discovery With Wmic
    description: Detects execution of wmic.exe querying the LDAP namespace for elevated domain groups such as Domain Admins or Enterprise Admins, indicating potential reconnaissance activity.
    platform: sigma
    severity: medium
    tactics:
      - discovery
    techniques:
      - T1069.002
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the elevated group discovery with wmic analytic logic in Splunk using EDR process telemetry.
      owner: Detection Engineering
      due: 48h
      evidence: The following analytic detects the execution of `wmic.exe` with command-line arguments querying specific elevated domain groups.
  enrichment_needed:
    - item: Process execution context for wmic.exe on endpoints
      owner: SOC
      reason: Determine if execution stems from legitimate administrative troubleshooting or unauthorized enumeration.
      evidence: Administrators or power users may use this command for troubleshooting.
  hunt_leads:
    - lead: Hunt for wmic.exe processes querying root directory ldap namespaces for privileged groups such as Domain Admins or Enterprise Admins.
      technique_id: T1069.002
      data_needed:
        - Sysmon EventID 1
        - Windows Event Log Security 4688
        - CrowdStrike ProcessRollup2
        - Cisco Endpoint Visibility Module Process Activity
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: It leverages Endpoint Detection and Response (EDR) telemetry to identify processes that access the LDAP namespace and search for groups like Domain Admins or Enterprise Admins.
  mitigation_plan:
    - priority: medium_term
      action: Monitor and restrict unauthorized usage of wmic.exe for Active Directory group enumeration where business needs permit.
      owner: IT Operations
      addresses: T1069.002
      evidence: This activity is significant as it indicates potential reconnaissance efforts by adversaries to identify high-privilege accounts within Active Directory.
  gaps:
    - Baseline of legitimate administrative usage of wmic.exe LDAP namespace queries in the target environment.
---

## Overview

The following analytic detects the execution of wmic.exe with command-line arguments querying specific elevated domain groups. It leverages Endpoint Detection and Response (EDR) telemetry to identify processes that access the LDAP namespace and search for groups like Domain Admins or Enterprise Admins. This activity is significant as it indicates potential reconnaissance efforts by adversaries to identify high-privilege accounts within Active Directory. If confirmed malicious, this behavior could lead to privilege escalation, allowing attackers to gain elevated access and control over critical network resources.

## Recommendation

Ingest logs containing process GUID, process name, parent process, and complete command-line executions using appropriate Splunk Technology Add-ons mapped to the Processes node of the Endpoint data model. Review process executions of wmic.exe interacting with root directory ldap namespaces for privileged groups to rule out legitimate administrative or power user troubleshooting.
