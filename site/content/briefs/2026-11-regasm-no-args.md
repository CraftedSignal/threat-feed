---
brief_id: brief-2026-11-30-regasm-no-args
event_id: brief-2026-11-30-regasm-no-args
revision: 1
activity_at: "2026-11-30T17:08:00Z"
title: 'Microsoft Windows: Regasm.exe execution without command-line arguments'
slug: 2026-11-regasm-no-args
description: This analytic detects instances of regasm.exe running without command-line arguments, a behavior that may indicate process injection or malicious code execution.
date: "2026-11-30T17:08:00Z"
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
tags:
  - defense-evasion
  - living-off-the-land
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1218.009
    technique_name: Regsvcs/Regasm
    evidence: This activity is significant as it may signal an attempt to evade detection or execute malicious code.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/detect_regasm_with_no_command_line_arguments.yml
  - https://attack.mitre.org/techniques/T1218/009/
  - https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1218.009/T1218.009.md
  - https://lolbas-project.github.io/lolbas/Binaries/Regasm/
action_plan:
  hunt_leads:
    - lead: Identify instances where regasm.exe or RegAsm.exe is executed with an empty command-line argument string, which is often indicative of process injection or evasion attempts.
      technique_id: T1218.009
      data_needed:
        - Sysmon EventID 1
        - Windows Event Log Security 4688
        - CrowdStrike ProcessRollup2
        - Cisco Endpoint Visibility Module Process Activity
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The analytic detects instances of regasm.exe running without command line arguments. This behavior typically indicates process injection, where another process manipulates regasm.exe.
---

## Overview
Regasm.exe is a utility used to register .NET assemblies. This detection identifies instances of regasm.exe running without command-line arguments, which typically indicates process injection where another process manipulates regasm.exe. This activity is significant as it may signal an attempt to evade detection or execute malicious code.

## Attack Chain
Adversaries may use regasm.exe to execute arbitrary code or load malicious payloads, often referred to as Living off the Land (LotL). The detection focuses on identifying the process name and command-line execution patterns associated with this abuse.

## Impact
If confirmed malicious, attackers could achieve code execution, potentially leading to privilege escalation, persistence, or access to sensitive information.

## Recommendation
To implement this detection, you must ingest EDR logs that include process GUID, process name, parent process, and complete command-line executions (e.g., Sysmon Event ID 1, Windows Event Log Security 4688, CrowdStrike ProcessRollup2, or Cisco Endpoint Visibility Module Process Activity). Logs must be mapped to the 'Processes' node of the 'Endpoint' data model using the Splunk Common Information Model (CIM). Investigate network connections, parallel processes, and suspicious module loads for further context. Filter false positives based on endpoint usage or process lineage.
