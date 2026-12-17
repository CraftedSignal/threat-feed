---
brief_id: brief-2026-12-16-linux-system-user-shell
event_id: brief-2026-12-16-linux-system-user-shell
revision: 1
activity_at: "2026-12-16T11:42:34Z"
title: Unusual Interactive Shell Launched from System User
slug: 2026-12-linux-system-user-shell
description: This rule detects interactive shells launched from Linux system users, which may indicate malicious activity given these accounts typically do not require such access.
date: "2026-12-16T11:42:34Z"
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
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1078
    technique_name: Valid Accounts
    subtechnique_id: T1078.003
    subtechnique_name: Local Accounts
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1564
    technique_name: Hide Artifacts
    subtechnique_id: T1564.002
    subtechnique_name: Hidden Users
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_interactive_shell_from_system_user.toml
  - https://www.elastic.co/security-labs/continuation-on-persistence-mechanisms
rules:
  - title: Unusual Interactive Shell Launched from System User
    description: This rule detects interactive shells launched from system users. System users typically do not require interactive shells, and their presence may indicate malicious activity.
    platform: sigma
    severity: medium
    data_sources:
      - process_creation
      - linux
rules_count: 1
---

## Overview
System users in Linux environments typically serve specific functions and do not require interactive shells. This rule monitors for processes initiated by these users where the process is flagged as interactive.

## Attack Chain
Adversaries may exploit valid system accounts to establish persistence or execute commands, bypassing security controls. The detection focuses on identifying these accounts when they deviate from their expected non-interactive behavior.

## Impact
Successful exploitation may allow an adversary to operate with the privileges of a system account to further malicious objectives on a host.

## Recommendation
Review detected processes to confirm if the interactive shell was expected for system maintenance or indicates a security incident. Ensure that only necessary processes are permitted to launch shells under these specific user contexts.
