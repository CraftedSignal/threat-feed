---
brief_id: brief-2026-11-30-ftype-abuse
event_id: brief-2026-11-30-ftype-abuse
revision: 1
activity_at: "2026-11-30T18:13:14Z"
title: Windows File Association Modification via Ftype
slug: 2026-11-ftype-abuse
description: The ftype command can be abused to modify Windows file associations, potentially enabling persistence, unauthorized code execution, or evasion of security controls.
date: "2026-11-30T18:13:14Z"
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
  likelihood: likely
tags:
  - execution
  - persistence
  - windows
vendors:
  - Microsoft
products:
  - Windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.003
    subtechnique_name: Windows Command Shell
    evidence: This analytic detects the use of the ftype command to modify Windows file associations.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_file_association_modification_via_ftype.yml
rules:
  - title: Windows File Association Modification via Ftype
    description: This analytic detects the use of the ftype command to modify Windows file associations, which may indicate an attempt to establish persistence, execute unauthorized code, or evade security controls.
    platform: sigma
    severity: medium
    tactics:
      - execution
      - persistence
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview
The ftype command is a built-in Windows utility used to display or modify file type associations. Adversaries can abuse this functionality to change how specific file types are handled, potentially redirecting legitimate file execution to malicious payloads.

## Attack Chain
Attackers utilize the ftype command to alter associations for file types. This modification can lead to the execution of unauthorized code when the associated file is opened, or provide a mechanism for persistence or evasion of security controls.

## Impact
Successful abuse may enable persistence, the execution of unauthorized code, or the evasion of security controls.

## Recommendation
Monitor process creation logs for the execution of ftype. Ensure EDR telemetry captures the process GUID, process name, parent process, and full command-line strings. Filter alerts for known authorized administrative maintenance activities.
