---
brief_id: brief-2026-12-17-macos-log-deletion
event_id: brief-2026-12-17-macos-log-deletion
revision: 1
activity_at: "2026-12-17T01:13:14Z"
title: macOS System Log Deletion or Truncation Detection
slug: 2026-12-macos-log-deletion
description: This rule identifies when a user on a macOS host deletes, securely erases, or truncates system, audit, or unified log data using system utilities.
date: "2026-12-17T01:13:14Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
tags:
  - 'Domain: Endpoint'
  - 'OS: macOS'
  - 'Use Case: Threat Detection'
  - 'Tactic: Defense Evasion'
  - 'Data Source: Elastic Defend'
vendors:
  - Apple
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1070
    technique_name: Indicator Removal
    evidence: Adversaries clear these logs to remove evidence of their activity and hinder forensic investigation.
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1070
    technique_name: Indicator Removal
    subtechnique_id: T1070.002
    subtechnique_name: Clear Linux or Mac System Logs
    evidence: Identifies when a user on a macOS host deletes, securely erases or truncates system, audit or unified log data with the log, rm, srm, shred, unlink, truncate or dd utilities.
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1070
    technique_name: Indicator Removal
    subtechnique_id: T1070.004
    subtechnique_name: File Deletion
    evidence: Identifies when a user on a macOS host deletes, securely erases or truncates system, audit or unified log data with the log, rm, srm, shred, unlink, truncate or dd utilities.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/defense_evasion_system_log_deletion_or_truncation.toml
  - https://www.loobins.io/binaries/log/
rules:
  - title: macOS System Log Deletion or Truncation
    description: Identifies when a user on a macOS host deletes, securely erases or truncates system, audit or unified log data with the log, rm, srm, shred, unlink, truncate or dd utilities.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1070
      - T1070.002
      - T1070.004
    data_sources:
      - process_creation
      - macos
rules_count: 1
---

## Overview
Adversaries clear macOS system, audit, and unified logs to remove evidence of activity and hinder forensic investigation. This rule identifies when a user deletes, securely erases, or truncates log data with the log, rm, srm, shred, unlink, truncate, dd, or find utilities. Built-in rotation performed by newsyslog, logd, and auditd does not match this detection.

## Attack Chain
- Identification of target log directories, including /private/var/db/diagnostics, /private/var/log, or /private/var/audit.
- Execution of system utilities to delete or truncate log files.
- Intentional removal of forensic evidence to evade detection.

## Impact
Successful deletion of log data prevents post-incident analysis and obscures adversarial actions on the host.

## Recommendation
Investigate alerts by reviewing process command lines to identify the targeted log store and inspecting the process tree to determine the origin, such as an interactive shell or script. Consider the host potentially compromised if the activity cannot be attributed to authorized administrative tasks. Preserve remaining telemetry (Elastic Defend events, memory, or surviving log archives) before remediation, and investigate preceding activity for signs of privilege escalation or other defense evasion techniques.
