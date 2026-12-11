---
brief_id: brief-2026-12-11-suspicious-which-discovery
event_id: brief-2026-12-11-suspicious-which-discovery
revision: 1
activity_at: "2026-12-11T12:38:26Z"
title: 'Linux: Suspicious which command enumeration'
slug: 2026-12-suspicious-which-discovery
description: This rule detects potential discovery activities on Linux systems by monitoring the execution of the which command with an unusually high number of arguments.
date: "2026-12-11T12:38:26Z"
type: advisory
types:
  - advisory
severities:
  - low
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
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1082
    technique_name: System Information Discovery
    evidence: Adversaries may leverage the which command to enumerate the system for useful installed utilities that may be used after compromising a system to escalate privileges or move latteraly across the network.
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1083
    technique_name: File and Directory Discovery
    evidence: Adversaries may leverage the which command to enumerate the system for useful installed utilities that may be used after compromising a system to escalate privileges or move latteraly across the network.
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1518
    technique_name: Software Discovery
    evidence: Adversaries may leverage the which command to enumerate the system for useful installed utilities that may be used after compromising a system to escalate privileges or move latteraly across the network.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/discovery_suspicious_which_command_execution.toml
action_plan:
  hunt_leads:
    - lead: Identify instances of the 'which' command with an unusually high count of arguments (10 or more), which indicates automated enumeration of installed utilities for system discovery.
      technique_id: T1082
      data_needed:
        - process.name
        - process.args_count
        - process.parent.name
        - process.parent.executable
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries may leverage the which command to enumerate the system for useful installed utilities that may be used after compromising a system to escalate privileges or move latteraly across the network.
    - lead: Monitor for process executions of 'which' that attempt to locate numerous system binaries or directories in a single command line, excluding known container paths and legitimate parent processes.
      technique_id: T1083
      data_needed:
        - process.name
        - process.args_count
        - process.parent.executable
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries may leverage the which command to enumerate the system for useful installed utilities that may be used after compromising a system to escalate privileges or move latteraly across the network.
    - lead: Search for suspicious 'which' command patterns used to verify the presence of offensive security tools or software packages, characterized by high-argument counts outside of legitimate shell scripting activity.
      technique_id: T1518
      data_needed:
        - process.name
        - process.args_count
        - process.parent.name
        - process.args
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries may leverage the which command to enumerate the system for useful installed utilities that may be used after compromising a system to escalate privileges or move latteraly across the network.
---

## Overview

The `which` command in Linux is used to locate the executable path of a binary. Adversaries may leverage this utility to enumerate the system for installed software, which can aid in privilege escalation or lateral movement. The detection rule flags instances where the `which` command is invoked with 10 or more arguments, excluding specific benign scenarios such as containerized environment paths, the 'jem' parent process, and the '--tty-only' flag.

## Attack Chain

Adversaries enumerate installed software and utilities on a compromised system to identify tools for further exploitation or lateral movement.

## Impact

Abuse of the `which` command may facilitate privilege escalation and lateral movement by allowing attackers to identify installed software and utilities.

## Recommendation

Deploy the provided detection logic to monitor for high-argument usage of the `which` utility. Investigate flagged executions by reviewing parent process lineage and the specific arguments passed. Refine the rule's exception list based on environment-specific usage patterns, such as common utility combinations with shell interpreters, to reduce false positives.
