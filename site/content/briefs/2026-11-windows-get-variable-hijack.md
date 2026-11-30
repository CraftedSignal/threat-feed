---
brief_id: brief-2026-11-30-windows-get-variable-hijack
event_id: brief-2026-11-30-windows-get-variable-hijack
revision: 1
activity_at: "2026-11-30T18:14:45Z"
title: Windows Hijacking of Get-Variable Cmdlet via WindowsApps
slug: 2026-11-windows-get-variable-hijack
description: Attackers can obtain persistence by placing a malicious Get-Variable.exe in the WindowsApps folder, causing it to execute when a PowerShell window is opened.
date: "2026-11-30T18:14:45Z"
type: threat
types:
  - threat
severities:
  - medium
actors:
  - Colibri
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
tags:
  - persistence
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1574.008
    technique_name: Path Interception by Search Order Hijacking
    evidence: An attacker can obtain persistence by hijacking the PowerShell cmdlet 'Get-Variable' by placing Get-Variable.exe in the WindowsApps folder.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_get_variable_exe_execution_from_windowsapps_folder.yml
  - https://thehackernews.com/2022/04/researchers-uncover-how-colibri-malware.html
rules:
  - title: Windows Get-Variable.EXE Execution from WindowsApps Folder
    description: Detects the execution of Get-Variable.exe from the WindowsApps folder, a technique used by the Colibri malware to obtain persistence.
    platform: sigma
    severity: medium
    tactics:
      - persistence
    techniques:
      - T1574.008
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview

Adversaries can obtain persistence by hijacking the PowerShell cmdlet 'Get-Variable' by placing a malicious Get-Variable.exe in the WindowsApps folder, which is part of the PowerShell path. Whenever a PowerShell window is opened, such as via a scheduled task, the malicious Get-Variable.exe will be run.

## Impact

Successful placement and subsequent execution of the malicious Get-Variable.exe within the WindowsApps directory allows an adversary to achieve persistence by ensuring the binary runs whenever a PowerShell window is opened.

## Recommendation

Monitor for the execution of Get-Variable.exe originating from the WindowsApps directory. Verify the origin and digital signature of the executable. This detection requires ingestion of logs containing process GUIDs, process names, parent processes, and complete command-line executions, normalized to the Endpoint data model.
