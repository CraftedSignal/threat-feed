---
brief_id: brief-2026-12-15-covenant-powershell-launcher
event_id: brief-2026-12-15-covenant-powershell-launcher
revision: 1
activity_at: "2026-12-15T16:03:27Z"
title: HackTool - Covenant PowerShell Launcher
slug: 2026-12-covenant-powershell-launcher
description: This brief provides detection logic for command-line patterns used by the Covenant C2 framework's PowerShell launcher.
date: "2026-12-15T16:03:27Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: roughly even chance
tags:
  - attack.execution
  - attack.stealth
  - attack.t1059.001
  - attack.t1564.003
affected_os:
  - windows
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.001
    subtechnique_name: PowerShell
    evidence: Detects suspicious command lines used in Covenant launchers
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1564
    technique_name: Hide Artifacts
    subtechnique_id: T1564.003
    subtechnique_name: Hidden Window
    evidence: Detects suspicious command lines used in Covenant launchers
    confidence_band: high
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/windows/process_creation/proc_creation_win_hktl_covenant.yml
  - https://specterops.io/blog/2020/06/04/covenant-v0-5/
  - https://github.com/cobbr/Covenant/blob/5decc3ccfab04e6e881ed00c9de649740dac8ad1/Covenant/Models/Launchers/PowerShellLauncher.cs
rules:
  - title: HackTool - Covenant PowerShell Launcher
    description: Detects suspicious command lines used in Covenant launchers
    platform: sigma
    severity: high
    tactics:
      - execution
      - stealth
    techniques:
      - T1059.001
      - T1564.003
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview
This brief documents detection signatures for command-line patterns utilized by the Covenant C2 framework's PowerShell launcher. These patterns identify specific combinations of PowerShell flags and strings used to execute payloads.

## Attack Chain
These command-line artifacts are associated with the execution of Covenant launchers, which leverage PowerShell to initiate C2 agent communication.

## Impact
The identified command-line patterns are indicative of the execution of a Covenant C2 launcher.

## Recommendation
Utilize the provided Sigma detection rule to monitor process creation logs for the specified command-line indicators.
