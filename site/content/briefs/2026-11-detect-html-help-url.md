---
brief_id: brief-2026-11-30-detect-html-help-url
event_id: brief-2026-11-30-detect-html-help-url
revision: 1
activity_at: "2026-11-30T17:07:07Z"
title: 'Microsoft HTML Help: Detection of remote CHM file execution'
slug: 2026-11-detect-html-help-url
description: This analytic detects the execution of hh.exe (HTML Help) loading a Compiled HTML Help (CHM) file from a remote URL, a technique used by attackers to execute malicious scripts via a legitimate, signed binary.
date: "2026-11-30T17:07:07Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic tested against known datasets in source.
tags:
  - defense-evasion
  - lolbas
  - windows
vendors:
  - Microsoft
products:
  - HTML Help
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1218.001
    technique_name: Compiled HTML File
    evidence: This detection leverages data from Endpoint Detection and Response (EDR) agents, focusing on command-line executions containing URLs to identify potential malicious CHM file usage.
    confidence_band: high
references:
  - https://attack.mitre.org/techniques/T1218/001/
  - https://lolbas-project.github.io/lolbas/Binaries/Hh/
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/detect_html_help_url_in_command_line.yml
rules:
  - title: Detect HTML Help URL in Command Line
    description: Detects the execution of hh.exe loading a Compiled HTML Help (CHM) file from a remote URL, which may indicate malicious script execution.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1218.001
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
    - action: Implement the provided detection rule for hh.exe command-line monitoring.
      owner: Detection Engineering
      due: 48h
      evidence: 'Source analytic: detect_html_help_url_in_command_line.yml'
  hunt_leads:
    - lead: Review endpoints for recent hh.exe executions involving network paths or external URL strings in command lines.
      technique_id: T1218.001
      data_needed:
        - Endpoint process logs
        - CommandLine
        - ParentProcessName
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: The detection identifies execution of hh.exe loading a Compiled HTML Help (CHM) file from a remote URL.
---

## Overview
This detection identifies the execution of the Microsoft HTML Help executable (hh.exe) when used to retrieve and load a Compiled HTML Help (CHM) file from a remote URL. This technique is often used by attackers to bypass security controls by leveraging a legitimate, signed Windows binary to host and execute malicious scripts, such as JScript or VBScript, facilitating unauthorized code execution or system compromise.

## Impact
Successful exploitation allows an attacker to run arbitrary scripts on the target system, potentially leading to full system compromise, data exfiltration, or further post-exploitation activity.

## Recommendation
Deploy the provided detection logic to monitor process-creation events for hh.exe executing with command-line arguments containing network protocols or remote paths. Ensure EDR logs include the process GUID, process name, parent process information, and full command-line strings, mapped to the Endpoint data model.
