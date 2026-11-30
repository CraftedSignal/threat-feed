---
brief_id: brief-2026-11-30-windows-scheduledjob-registry
event_id: brief-2026-11-30-windows-scheduledjob-registry
revision: 1
activity_at: "2026-11-30T18:09:42Z"
title: 'Microsoft Windows: EnableAt registry modification for scheduled task persistence'
slug: 2026-11-windows-scheduledjob-registry
description: This analytic detects the creation of a new DWORD value named "EnableAt" in the registry path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Configuration", which enables the use of at.exe or WMI Win32_ScheduledJob commands.
date: "2026-11-30T18:09:42Z"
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
  - persistence
  - execution
  - windows
  - registry
vendors:
  - Microsoft
  - Splunk
products:
  - Splunk Cloud
  - Splunk Enterprise
  - Splunk Enterprise Security
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1053
    technique_name: Scheduled Task/Job
    subtechnique_id: T1053.005
    subtechnique_name: Scheduled Task
    evidence: This modification enables the use of the at.exe or wmi Win32_ScheduledJob commands to add scheduled tasks on a Windows endpoint.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_enable_win32_scheduledjob_via_registry.yml
  - https://securityonline.info/wmiexec-regout-get-outputdata-response-from-registry/
  - https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-scheduledjob
rules:
  - title: Windows Enable Win32 ScheduledJob via Registry
    description: Detects the creation of a new DWORD value named "EnableAt" in the registry path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Configuration".
    platform: sigma
    severity: medium
    data_sources:
      - registry_set
      - windows
rules_count: 1
---

## Overview

Security teams should monitor for the creation of a new DWORD value named "EnableAt" in the registry path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Configuration". This modification enables the use of at.exe or WMI Win32_ScheduledJob commands to add scheduled tasks on a Windows endpoint. This activity is significant because it may indicate that an attacker is enabling the ability to schedule tasks.

## Attack Chain

- T1053.005 (Scheduled Task/Job): The registry modification enables the use of at.exe or WMI Win32_ScheduledJob commands to add scheduled tasks.

## Impact

If confirmed malicious, this could allow persistent code execution on the system.

## Recommendation

- Deploy the provided detection logic to monitor registry events for the EnableAt value creation. 
- Ensure the latest CIM App 4.20 or higher is installed and the latest TA for the endpoint product is configured to ingest registry event data.
