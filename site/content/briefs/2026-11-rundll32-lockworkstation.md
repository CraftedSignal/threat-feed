---
brief_id: brief-2026-11-30-rundll32-lockworkstation
event_id: brief-2026-11-30-rundll32-lockworkstation
revision: 1
activity_at: "2026-11-30T17:39:20Z"
title: Rundll32 LockWorkStation usage
slug: 2026-11-rundll32-lockworkstation
description: The execution of rundll32.exe with the user32.dll,LockWorkStation parameter has been observed in CONTI ransomware tooling for defense evasion.
date: "2026-11-30T17:39:20Z"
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
tags:
  - defense-evasion
  - ransomware
  - endpoint
vendors:
  - Microsoft
products:
  - Windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1218.011
    technique_name: Rundll32
    evidence: This activity is significant as it is an uncommon method to lock a screen and has been observed in CONTI ransomware tooling for defense evasion.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/rundll32_lockworkstation.yml
  - https://threadreaderapp.com/thread/1423361119926816776.html
rules:
  - title: Rundll32 LockWorkStation
    description: Detects the execution of rundll32.exe with user32.dll,LockWorkStation, which is used to lock the workstation via command line. This activity is significant as an uncommon method to lock a screen and has been observed in CONTI ransomware tooling for defense evasion.
    platform: sigma
    severity: medium
    techniques:
      - T1218.011
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview
The rundll32.exe command executed with the user32.dll,LockWorkStation parameter is an uncommon method used to lock a workstation. This activity has been observed in CONTI ransomware tooling.

## Attack Chain
This activity is categorized as a defense evasion technique used to hinder incident response efforts.

## Impact
If confirmed malicious, this technique could indicate an attempt to evade detection and hinder incident response efforts.

## Recommendation
Ingest logs containing process GUID, process name, and complete command-line executions from EDR agents, mapped to the Endpoint data model. Implement the detection search to monitor for this specific command-line pattern.
