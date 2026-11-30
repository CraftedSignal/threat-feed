---
brief_id: brief-2026-11-30-permission-modification-takeown
event_id: brief-2026-11-30-permission-modification-takeown
revision: 1
activity_at: "2026-11-30T17:31:47Z"
title: Windows takeown.exe utility misuse for permission modification
slug: 2026-11-permission-modification-takeown
description: Threat actors, including ransomware operators, use the native takeown.exe utility to change file and directory ownership to facilitate encryption or deletion.
date: "2026-11-30T17:31:47Z"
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
  validation_status: Detection rule generated based on documented behavior.
tags:
  - ransomware
  - defense-evasion
  - endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1222
    technique_name: File and Directory Permissions Modification
    subtechnique_id: T1222.001
    subtechnique_name: Windows File and Directory Permissions Modification
    evidence: The following analytic detects the modification of file or directory permissions using the takeown.exe Windows application.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/permission_modification_using_takeown_app.yml
rules:
  - title: Detect Permission Modification via takeown.exe
    description: Detects the execution of takeown.exe with the /f argument, which is commonly used to modify file or directory ownership in preparation for malicious encryption or data destruction.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1222.001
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
    - action: Deploy the provided Sigma rule to detect takeown.exe usage.
      owner: Detection Engineering
      due: 48h
      evidence: Source identifies takeown.exe usage as a common ransomware TTP.
  hunt_leads:
    - lead: Investigate historical execution of takeown.exe in environment to baseline administrative behavior.
      technique_id: T1222.001
      data_needed:
        - Process creation logs (Event ID 1)
        - Command line arguments
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: takeown.exe is a normal windows application that may used by network operator.
---

## Overview

The Windows utility takeown.exe is a native system tool designed to allow administrators to take ownership of files or directories. Security research and behavioral analysis indicate that this utility is frequently abused by ransomware groups to seize control of sensitive files or system directories. By modifying file ownership, actors can circumvent access control restrictions, enabling them to proceed with unauthorized data encryption or destruction.

## Impact

Abuse of takeown.exe may lead to unauthorized access, encryption, or destruction of critical system data. This activity typically occurs as a precursor to disruptive operations, such as ransomware deployment.

## Recommendation

Detection teams should monitor for the execution of takeown.exe, particularly when paired with the /f argument which specifies the file or directory to modify. Baseline environmental activity to account for legitimate administrative usage by network operators.
