---
brief_id: brief-2026-12-08-schtasks-system-privileges
event_id: brief-2026-12-08-schtasks-system-privileges
revision: 1
activity_at: "2026-12-08T07:37:10Z"
title: Schtasks Creation Or Modification With SYSTEM Privileges
slug: 2026-12-schtasks-system-privileges
description: This detection rule identifies the creation or update of scheduled tasks configured to run with NT AUTHORITY\SYSTEM privileges.
date: "2026-12-08T07:37:10Z"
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
  - privilege-escalation
  - execution
  - persistence
affected_os:
  - windows
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1053
    technique_name: Scheduled Task/Job
    subtechnique_id: T1053.005
    subtechnique_name: Scheduled Task
    evidence: Detects the creation or update of a scheduled task to run with "NT AUTHORITY\SYSTEM" privileges
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1053
    technique_name: Scheduled Task/Job
    subtechnique_id: T1053.005
    subtechnique_name: Scheduled Task
    evidence: Detects the creation or update of a scheduled task to run with "NT AUTHORITY\SYSTEM" privileges
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1053
    technique_name: Scheduled Task/Job
    subtechnique_id: T1053.005
    subtechnique_name: Scheduled Task
    evidence: Detects the creation or update of a scheduled task to run with "NT AUTHORITY\SYSTEM" privileges
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/windows/process_creation/proc_creation_win_schtasks_system.yml
  - https://www.elastic.co/security-labs/exploring-the-qbot-attack-pattern
  - https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks
rules:
  - title: Schtasks Creation Or Modification With SYSTEM Privileges
    description: Detects the creation or update of a scheduled task to run with NT AUTHORITY\SYSTEM privileges.
    platform: sigma
    severity: high
    tactics:
      - execution
      - persistence
      - privilege-escalation
    techniques:
      - T1053.005
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview

Adversaries can use `schtasks.exe` to create or modify scheduled tasks to run with `NT AUTHORITY\SYSTEM` privileges. This detection rule identifies such activity, which may be associated with persistence, execution, or privilege escalation.

## Attack Chain

- Execution: The use of `schtasks.exe` to create or modify tasks.
- Privilege Escalation / Persistence: The configuration of tasks to execute as `NT AUTHORITY\SYSTEM`.

## Impact

Scheduled tasks configured with high-level system privileges can be used to execute arbitrary code with elevated permissions, potentially facilitating persistence or privilege escalation.

## Recommendation

Deploy the provided Sigma rule to monitor for `schtasks.exe` usage involving the `/ru` parameter and `SYSTEM` identifiers. Ensure appropriate process creation logging is enabled to capture command-line arguments.
