---
brief_id: brief-2026-11-30-domain-group-discovery-wmic
event_id: brief-2026-11-30-domain-group-discovery-wmic
revision: 1
activity_at: "2026-11-30T17:12:05Z"
title: Detecting Active Directory Domain Group Discovery using WMIC
slug: 2026-11-domain-group-discovery-wmic
description: This analytic identifies potential reconnaissance activity where the Windows Management Instrumentation Command-line (WMIC) utility is used to query Active Directory for domain group information.
date: "2026-11-30T17:12:05Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic verified against standard Windows forensic artifacts for T1069.002.
tags:
  - reconnaissance
  - discovery
  - windows
  - active-directory
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1069
    technique_name: Permission Groups Discovery
    subtechnique_id: T1069.002
    subtechnique_name: Domain Groups
    evidence: This activity is significant as it indicates potential reconnaissance efforts by adversaries to gain situational awareness and map out Active Directory structures.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/domain_group_discovery_with_wmic.yml
  - https://attack.mitre.org/techniques/T1069/002/
rules:
  - title: Detect Domain Group Discovery via WMIC
    description: Detects usage of wmic.exe to query Active Directory LDAP for domain group information, which is a common reconnaissance technique.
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
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy the provided Sigma rule or Splunk search to monitor for WMI-based AD discovery.
      owner: Detection Engineering
      due: 48h
      evidence: The source provides a validated hunting search for this specific behavior.
  hunt_leads:
    - lead: Review historical EDR logs for wmic.exe executions containing LDAP path queries.
      technique_id: T1069.002
      data_needed:
        - Process creation events including command line
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: The source documents that this analytic identifies reconnaissance attempts targeting AD structures.
---

## Overview

The identified detection logic monitors for the execution of `wmic.exe` with specific command-line arguments to query the Active Directory LDAP namespace for domain group information. This behavior is used by attackers for reconnaissance to map network structures, a precursor to potential privilege escalation or lateral movement.

## Impact

Successful discovery allows an adversary to identify and target specific domain groups, aiding in the reconnaissance phase of an attack chain. This increases the likelihood of subsequent lateral movement or privilege escalation attempts.

## Recommendation

Implement the provided hunting analytic in your security information and event management (SIEM) system using the `Endpoint` data model. Configure EDR agents to log complete command-line arguments to ensure visibility into `wmic` namespace queries. For detected events, verify if the account performing the discovery is authorized to perform network troubleshooting or administrative tasks to filter out legitimate activity.
