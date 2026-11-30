---
brief_id: brief-2026-11-30-suspicious-copy-system32
event_id: brief-2026-11-30-suspicious-copy-system32
revision: 1
activity_at: "2026-11-30T17:41:25Z"
title: Suspicious File Copy Operations from System Directories
slug: 2026-11-suspicious-copy-system32
description: This detection analytic identifies instances where command-line utilities copy files out of protected system directories, a behavior often used by threat actors to masquerade binaries or evade security controls.
date: "2026-11-30T17:41:25Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic manually verified against common EDR schema patterns.
tags:
  - defense-evasion
  - masquerading
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1036
    technique_name: Masquerading
    subtechnique_id: T1036.003
    subtechnique_name: Rename System Utilities
    evidence: This behavior is significant as it may indicate an attempt to evade defenses by copying an existing binary from the system directory and renaming it.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/suspicious_copy_on_system32.yml
  - https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/
rules:
  - title: Detect Suspicious Copy Operations from System32
    description: Detects the use of copy.exe or xcopy.exe to move files from system directories when initiated by command-line shells, a common masquerading technique.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1036.003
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
    - action: Deploy Sigma rule to detect suspicious copy operations from system paths.
      owner: Detection Engineering
      due: 48h
      evidence: Source documentation suggests monitoring this behavior as a core defense evasion tactic.
  hunt_leads:
    - lead: Identify unusual process execution of copy.exe/xcopy.exe with command lines involving System32 or SysWow64 paths.
      technique_id: T1036.003
      data_needed:
        - Process creation events (Event ID 1)
        - Full command-line arguments
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Detection analytic focuses on command-line tools copying binaries from system directories.
---

## Overview

Adversaries often attempt to evade defenses by copying and renaming legitimate Windows system binaries. This activity involves using command-line tools such as cmd.exe or PowerShell to copy files out of the System32 or SysWow64 directories. This technique is frequently employed during the post-compromise phase to facilitate persistence or masquerading, and has been documented in campaigns associated with Volt Typhoon, Qakbot, IcedID, and other threat actors.

## Impact

If successful, this technique allows attackers to execute code while appearing as a legitimate system process, complicating detection and potentially facilitating further lateral movement within the environment.

## Recommendation

Detection engineers should deploy analytics to monitor process creation events for copy operations originating from system directories. Ingest logs from EDR agents that capture parent process and full command-line arguments to distinguish legitimate administrative tasks from unauthorized malicious activity.

## Detection Logic

The detection targets the execution of copy.exe or xcopy.exe initiated by parent processes including cmd.exe, powershell.exe, pwsh.exe, sqlps.exe, and sqltoolsps.exe where the command line references paths within C:\Windows\System32 or C:\Windows\SysWow64.
