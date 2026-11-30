---
brief_id: brief-2026-11-30-mshta-child-processes
event_id: brief-2026-11-30-mshta-child-processes
revision: 1
activity_at: "2026-11-30T17:30:58Z"
title: Mshta spawning rundll32 or regsvr32 processes
slug: 2026-11-mshta-child-processes
description: The mshta.exe process is used to spawn rundll32.exe or regsvr32.exe child processes, a technique associated with malware like Trickbot and IcedID to execute malicious payloads.
date: "2026-11-30T17:30:58Z"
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
qa_status:
  verdict: pass
  validation_status: Detection logic defined based on EDR process telemetry; environment validation required to ensure full command-line visibility
tags:
  - defense-evasion
  - living-off-the-land
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1218
    technique_name: System Binary Proxy Execution
    subtechnique_id: T1218.005
    subtechnique_name: Mshta
    evidence: This activity is significant as it is a known technique used by malware like Trickbot to load malicious DLLs and execute payloads.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/mshta_spawning_rundll32_or_regsvr32_process.yml
  - https://twitter.com/cyb3rops/status/1416050325870587910?s=21
rules:
  - title: Detect Mshta spawning Rundll32 OR Regsvr32
    description: Detects mshta.exe spawning rundll32.exe or regsvr32.exe, a technique used by malware to load malicious DLLs
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1218.005
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy Sigma rule or equivalent query to SIEM
      owner: Detection Engineering
      due: 48h
      evidence: High fidelity of the indicator for LotL activity
  hunt_leads:
    - lead: Identify mshta.exe spawning suspicious child processes other than rundll32.exe or regsvr32.exe
      technique_id: T1218.005
      data_needed:
        - Endpoint process creation logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Mshta is a common Lolbin and can be used to execute other malicious scripts or binaries
---

## Overview

Malware, including Trickbot and IcedID, utilizes mshta.exe to spawn rundll32.exe or regsvr32.exe child processes to facilitate the execution of malicious DLLs and payloads. This behavior is a form of Living off the Land (LotL) and is rarely observed in legitimate environments, serving as an indicator of potential system compromise, arbitrary code execution, or additional malware download activity.

## Impact

If the observed activity is confirmed as malicious, it may facilitate arbitrary code execution, privilege escalation, or the download and execution of further malware payloads within the environment.

## Recommendation

Detection engineers should implement monitoring for parent-child process relationships where mshta.exe is the parent and either rundll32.exe or regsvr32.exe is the child process. Ensure that endpoint telemetry includes process GUID, process name, and complete command-line execution arguments.
