---
brief_id: brief-2026-11-30-prohibited-cmd-spawn
event_id: brief-2026-11-30-prohibited-cmd-spawn
revision: 1
activity_at: "2026-11-30T17:07:22Z"
title: Endpoint detection of unauthorized cmd.exe execution
slug: 2026-11-prohibited-cmd-spawn
description: This analytic identifies suspicious execution patterns where prohibited or typically non-interactive applications spawn cmd.exe, a behavior often associated with adversary activity including the NOBELIUM group.
date: "2026-11-30T17:07:22Z"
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
  validation_status: Detection logic defined in source as a Splunk hunting search; needs environment validation to define the prohibited apps lookup.
tags:
  - endpoint
  - execution
  - cmd.exe
  - hunting
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.003
    subtechnique_name: Windows Command Shell
    evidence: The analytic detects executions of cmd.exe spawned by processes that are commonly abused by attackers and do not typically launch cmd.exe.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/detect_prohibited_applications_spawning_cmd_exe.yml
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  hunt_leads:
    - lead: Identify processes in your environment that launch cmd.exe and baseline them against known-good behavior to identify prohibited parents.
      technique_id: T1059.003
      data_needed:
        - Sysmon Event ID 1
        - Windows Event Log Security 4688
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: The analytic detects executions of cmd.exe spawned by processes that are commonly abused by attackers and do not typically launch cmd.exe.
  mitigation_plan:
    - priority: short_term
      action: Baseline all processes that commonly spawn cmd.exe and build an allowlist to minimize false positives for the hunting rule.
      owner: Detection Engineering
      addresses: T1059.003
      evidence: There are circumstances where an application may legitimately execute and interact with the Windows command-line interface.
---

## Overview

The detection rule identifies when cmd.exe is launched by processes that are commonly abused by attackers and do not typically interact with the Windows command-line interface. This behavior is a frequent indicator of command execution abuse and may be a precursor to unauthorized code execution, persistence, or privilege escalation. The analytic leverages endpoint telemetry to correlate process parentage, focusing on process GUIDs, names, and command-line arguments.

## Impact

If the spawned cmd.exe execution is confirmed malicious, the activity may lead to unauthorized code execution, privilege escalation, or persistence within the environment.

## Recommendation

- Deploy the hunting analytic to monitor for cmd.exe spawning from known prohibited applications defined in your environment lookup file.
- Ensure EDR agents are correctly configured to ingest process GUID, parent process, and full command-line execution telemetry into your SIEM.
- Investigate instances where suspicious parent processes spawn cmd.exe to determine if the behavior is legitimate software interaction or unauthorized activity.
- Update the prohibited applications lookup file based on environment-specific baselines to minimize false positives.
