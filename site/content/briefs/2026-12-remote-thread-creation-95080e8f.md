---
brief_id: brief-2026-12-31-remote-thread-creation-95080e8f
event_id: brief-2026-12-31-remote-thread-creation-95080e8f
revision: 1
activity_at: "2026-12-31T13:51:44Z"
title: Remote Thread Creation In Uncommon Target Image
slug: 2026-12-remote-thread-creation-95080e8f
description: This rule detects uncommon target processes for remote thread creation which is associated with process injection.
date: "2026-12-31T13:51:44Z"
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
  - attack.privilege-escalation
  - attack.stealth
  - attack.t1055.003
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1055
    technique_name: Process Injection
    subtechnique_id: T1055.003
    subtechnique_name: Thread Execution Hijacking
    evidence: Detects uncommon target processes for remote thread creation
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/windows/create_remote_thread/create_remote_thread_win_susp_uncommon_target_image.yml
  - https://web.archive.org/web/20220319032520/https://blog.redbluepurple.io/offensive-research/bypassing-injection-detection
rules:
  - title: Remote Thread Creation In Uncommon Target Image
    description: Detects uncommon target processes for remote thread creation.
    platform: sigma
    severity: medium
    data_sources:
      - create_remote_thread
      - windows
rules_count: 1
---

## Overview
This rule identifies instances of remote thread creation targeting processes that are typically not associated with this behavior on Windows systems.

## Attack Chain
- Technique: T1055.003 (Thread Execution Hijacking)
- Tactic: Privilege Escalation, Stealth

## Impact
Remote thread creation may be used to execute code within the address space of another process.

## Recommendation
Monitor Windows create_remote_thread events targeting uncommon processes such as calc.exe, notepad.exe, or spoolsv.exe. Ensure the provided Sigma detection logic is applied and account for environment-specific exclusions as noted.
