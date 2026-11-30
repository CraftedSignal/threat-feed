---
brief_id: brief-2026-11-30-bcdedit-repair-mode
event_id: brief-2026-11-30-bcdedit-repair-mode
revision: 1
activity_at: "2026-11-30T17:34:11Z"
title: 'Windows: Bcdedit command used to disable automatic repair mode'
slug: 2026-11-bcdedit-repair-mode
description: This analytic detects the execution of 'bcdedit.exe' with parameters configured to ignore boot failures, a technique used by ransomware to prevent system recovery.
date: "2026-11-30T17:34:11Z"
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
  validation_status: Detection logic is grounded in industry-standard process execution monitoring.
tags:
  - ransomware
  - endpoint
  - impact
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1490
    technique_name: Inhibit System Recovery
    evidence: The following analytic detects the execution of "bcdedit.exe" with parameters to set the boot status policy to ignore all failures.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/prevent_automatic_repair_mode_using_bcdedit.yml
  - https://jsac.jpcert.or.jp/archive/2020/pdf/JSAC2020_1_tamada-yamazaki-nakatsuru_en.pdf
rules:
  - title: Detect Bcdedit execution to disable automatic repair
    description: Detects the execution of bcdedit.exe with parameters designed to ignore all boot failures, a known ransomware technique to prevent system recovery.
    platform: sigma
    severity: medium
    tactics:
      - impact
    techniques:
      - T1490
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
    - action: Deploy Sigma rule to monitor for bcdedit.exe bootstatuspolicy modifications.
      owner: Detection Engineering
      due: 48h
      evidence: Detection rule derived from Splunk ES content.
---

## Overview

The detection identifies the use of 'bcdedit.exe' to set the 'bootstatuspolicy' parameter to 'ignoreallfailures'. This activity is commonly employed by ransomware actors to disable the Windows Automatic Repair mode. By preventing the operating system from booting into repair mode after a failure, adversaries hinder recovery efforts and maintain control over the compromised system.

## Impact

Successful execution of this command prevents the system from triggering automated repair processes, complicating incident response and recovery, and potentially ensuring that an infected machine remains unusable for the victim.

## Recommendation

Detection teams should implement telemetry ingestion for command-line arguments to monitor for suspicious 'bcdedit' usage. The provided Sigma rule should be deployed and tuned to exclude legitimate administrative activity related to system testing and debugging.

- Deploy the provided Sigma rule to your SIEM to detect attempts to disable boot repair mechanisms.
- Investigate 'bcdedit.exe' process executions that utilize the 'bootstatuspolicy' and 'ignoreallfailures' arguments.
- Ensure EDR agents are capturing full command-line strings for all processes.
