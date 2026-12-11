---
brief_id: brief-2026-11-30-fsutil-zeroing
event_id: brief-2026-11-30-fsutil-zeroing
revision: 1
activity_at: "2026-11-30T17:15:46Z"
title: 'Endpoint Detection: FSUTIL File Zeroing Activity'
slug: 2026-11-fsutil-zeroing
description: The 'fsutil' command with the 'setzerodata' parameter is used by ransomware actors, such as LockBit, to zero out file content to erase malware artifacts and hinder forensic investigation.
date: "2026-11-30T17:15:46Z"
type: threat
types:
  - threat
severities:
  - medium
actors:
  - LockBit
  - BITWISE SPIDER
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
tags:
  - ransomware
  - defense-evasion
vendors:
  - Microsoft
products:
  - Windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1070
    technique_name: Indicator Removal
    evidence: This activity is significant because it is a technique used by ransomware, such as LockBit, to evade detection by erasing its malware path after encrypting the host.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/fsutil_zeroing_file.yml
  - https://app.any.run/tasks/e0ac072d-58c9-4f53-8a3b-3e491c7ac5db/
  - https://news.sophos.com/en-us/2020/04/24/lockbit-ransomware-borrows-tricks-to-keep-up-with-revil-and-maze/
rules:
  - title: Fsutil Zeroing File
    description: The following analytic detects the execution of the 'fsutil' command with the 'setzerodata' parameter, which zeros out a target file. This detection leverages data from Endpoint Detection and Response (EDR) agents, focusing on process names and command-line arguments.
    platform: sigma
    severity: medium
    techniques:
      - T1070
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview
The 'fsutil' command-line utility can be abused to zero out data within a specific file using the 'setzerodata' parameter. This technique is observed in post-encryption ransomware activity, where actors attempt to cover their tracks by destroying evidence of the malware's path and operations. This action impedes forensic analysis and complicates incident response efforts by removing data.

## Attack Chain
This technique is utilized post-encryption to evade detection by erasing the malware's path after the host is encrypted.

## Impact
If confirmed malicious, this action hinders forensic investigations and allows attackers to cover their tracks, complicating incident response efforts.

## Recommendation
Monitor endpoint process execution telemetry for the invocation of 'fsutil.exe' with the 'setzerodata' argument. Implement detection by ingesting logs containing process GUIDs, process names, parent processes, and complete command-line executions. Use the Splunk Common Information Model (CIM) to map logs to the `Processes` node of the `Endpoint` data model.
