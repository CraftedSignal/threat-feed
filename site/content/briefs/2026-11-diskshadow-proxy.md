---
brief_id: brief-2026-11-30-diskshadow-proxy
event_id: brief-2026-11-30-diskshadow-proxy
revision: 1
activity_at: "2026-11-30T18:08:54Z"
title: Microsoft Windows DiskShadow proxy execution
slug: 2026-11-diskshadow-proxy
description: The Windows DiskShadow utility can be misused via its scripting mode to execute arbitrary code, a technique categorized as Living off the Land.
date: "2026-11-30T18:08:54Z"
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
tags:
  - living-off-the-land
  - endpoint
  - proxy-execution
vendors:
  - Microsoft
products:
  - Windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1218
    technique_name: System Binary Proxy Execution
    evidence: This activity is significant because DiskShadow.exe is typically used for legitimate backup operations, but its misuse can indicate an attempt to execute unauthorized code.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_diskshadow_proxy_execution.yml
  - https://bohops.com/2018/03/26/diskshadow-the-return-of-vss-evasion-persistence-and-active-directory-database-extraction/
rules:
  - title: Detect Windows DiskShadow Proxy Execution
    description: Detects the use of DiskShadow.exe in scripting mode by monitoring command-line executions containing -s or /s flags.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1218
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
    - action: Deploy detection logic to monitor for diskshadow.exe with scripting arguments.
      due: 48h
      evidence: DiskShadow is a signed binary and its misuse for proxy execution is a known technique.
  hunt_leads:
    - lead: Identify baseline usage of diskshadow.exe to establish a filter for legitimate backup scripts.
      technique_id: T1218
      data_needed:
        - Endpoint process execution logs
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Administrators using the DiskShadow tool in their infrastructure as a main backup tool with scripts will cause false positives.
  mitigation_plan:
    - priority: medium_term
      action: Implement filtering for known legitimate backup scripts using DiskShadow.
      addresses: Reducing false positives in production environments.
      evidence: Legitimate backup operations can cause false positives for this detection.
---

## Overview

DiskShadow.exe is a legitimate Windows utility intended for volume shadow copy operations. Adversaries can misuse its scripting mode, invoked via '-s' or '/s' flags, to execute arbitrary unsigned code. As a signed system binary, its use for proxy execution allows for potential detection evasion.

## Attack Chain

Adversaries invoke DiskShadow.exe with the scripting flag ('-s' or '/s') to execute scripts containing arbitrary commands.

## Impact

Misuse of DiskShadow for proxy execution can lead to unauthorized code execution, potentially compromising the system and enabling further malicious activities.

## Recommendation

Monitor command-line executions for DiskShadow.exe in scripting mode. Administrators using DiskShadow for legitimate backup operations should establish baselines to filter false positives.
