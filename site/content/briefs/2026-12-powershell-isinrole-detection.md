---
brief_id: brief-2026-12-12-powershell-isinrole-detection
event_id: brief-2026-12-12-powershell-isinrole-detection
revision: 1
activity_at: "2026-12-12T11:36:41Z"
title: PowerShell Execution Using IsInRole Method
slug: 2026-12-powershell-isinrole-detection
description: This analytic detects PowerShell script execution that checks the current user's privilege level using the IsInRole method while loading .NET assemblies through various reflection methods.
date: "2026-12-12T11:36:41Z"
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
products:
  - PowerShell
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.001
    subtechnique_name: PowerShell
    evidence: It leverages PowerShell Script Block Logging (EventCode 4104) to inspect the ScriptBlockText for this combination.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/powershell_execution_using_isinrole_method.yml
  - https://blackpointcyber.com/blog/remotepanel-and-boundsiphon-a-dual-payload-toolkit-for-persistent-access-and-browser-theft/
rules:
  - title: PowerShell Execution Using IsInRole Method
    description: Detects PowerShell script execution that checks the current user's privilege level using the IsInRole method while loading .NET assemblies through reflection methods.
    platform: sigma
    severity: medium
    data_sources:
      - powershell_script_block_logging
      - powershell
rules_count: 1
---

## Overview

This analytic detects PowerShell script execution that verifies the current user's privilege level using the IsInRole method (for example, [Security.Principal.WindowsBuiltInRole]::Administrator) while also loading .NET assemblies through reflection methods such as LoadFrom, LoadFile, LoadWithPartialName, Assembly.Load, or UnsafeLoadFrom. It leverages PowerShell Script Block Logging (EventCode 4104) to inspect the ScriptBlockText for this combination.

## Attack Chain

Malware loaders, such as those used by the RemotePanel RAT, commonly verify whether they are running with administrative rights before loading and executing in-memory .NET payloads. This verification determines their next steps, such as privilege escalation or persistence.

## Impact

Malware loaders use this pattern to verify administrative rights before executing in-memory .NET payloads for further activity, such as privilege escalation or persistence.

## Recommendation

Ingest PowerShell operational logs (EventCode 4104). The powershell macro may require modification to match the local sourcetype or to include an index.
