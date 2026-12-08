---
brief_id: brief-2026-12-08-koadic-execution
event_id: brief-2026-12-08-koadic-execution
revision: 1
activity_at: "2026-12-08T06:35:43Z"
title: HackTool - Koadic Execution
slug: 2026-12-koadic-execution
description: The Koadic C2 implant executes commands via cmd.exe by chaining a codepage switch with output redirection to a temporary file.
date: "2026-12-08T06:35:43Z"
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
  - attack.t1059.003
  - attack.t1059.005
  - attack.t1059.007
affected_os:
  - windows
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Detects Koadic C2 implant command execution via cmd.exe, where it silently runs commands by chaining a codepage switch (chcp) with output redirection to a temporary file.
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/windows/process_creation/proc_creation_win_hktl_koadic.yml
  - https://unit42.paloaltonetworks.com/unit42-sofacy-groups-parallel-attacks/
  - https://github.com/offsecginger/koadic/blob/457f9a3ff394c989cdb4c599ab90eb34fb2c762c/data/stager/js/stdlib.js#L955
  - https://blog.f-secure.com/hunting-for-koadic-a-com-based-rootkit/
rules:
  - title: HackTool - Koadic Execution
    description: Detects Koadic C2 implant command execution via cmd.exe, where it silently runs commands by chaining a codepage switch (chcp) with output redirection to a temporary file.
    platform: sigma
    severity: high
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview
The Koadic C2 implant executes commands via cmd.exe by chaining a codepage switch (chcp) with output redirection to a temporary file.

## Attack Chain
The command execution pattern involves the execution of cmd.exe with "/q /c" flags, followed by a "chcp" command, an ampersand, and output redirection using "1>" to a temporary file.

## Impact
Execution of commands via the Koadic C2 implant.

## Recommendation
Monitor process creation events for cmd.exe executions matching the described command line pattern.
