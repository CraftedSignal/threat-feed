---
brief_id: brief-2026-12-09-linux-reverse-shell
event_id: brief-2026-12-09-linux-reverse-shell
revision: 1
activity_at: "2026-12-09T12:17:19Z"
title: 'Linux: Reverse shell activity via TCP utilities'
slug: 2026-12-linux-reverse-shell
description: This detection logic identifies reverse shell activity on Linux systems by correlating network connections with subsequent interactive shell process creation.
date: "2026-12-09T12:17:19Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic requires environment-specific tuning to manage false positives from administrative activity.
tags:
  - linux
  - execution
  - c2
  - reverse-shell
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
    evidence: This detection rule identifies suspicious network traffic patterns associated with TCP reverse shell activity.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    evidence: This detection rule identifies suspicious network traffic patterns associated with TCP reverse shell activity.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1095
    technique_name: Non-Application Layer Protocol
    evidence: This detection rule identifies suspicious network traffic patterns associated with TCP reverse shell activity.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/execution_shell_via_tcp_cli_utility_linux.toml
  - https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Reverse%20Shell%20Cheatsheet.md
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy detection for shell process creation following network activity
      owner: Detection Engineering
      due: 48h
      evidence: Source rule logic provides detection strategy.
  hunt_leads:
    - lead: Search for interactive shell process creation with arguments indicative of shell redirection, such as -i, -il, or parent processes named socat with exec arguments.
      technique_id: T1059.004
      data_needed:
        - Process creation events including parent process information and command line arguments
        - Network connection start events
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The logic monitors shell processes with interactive flags or spawned by tools like socat.
  mitigation_plan:
    - priority: short_term
      action: Baseline authorized administrative scripts and tools that use interactive shells to create allowlist exceptions.
      owner: SOC
      addresses: False positive reduction
      evidence: The source explicitly lists legitimate administrative tasks and automated scripts as primary false positive sources.
---

## Overview

This brief provides detection logic for identifying potential TCP reverse shell activity on Linux systems. Adversaries often utilize reverse shells to establish unauthorized remote access, initiating connections from a target system back to their infrastructure. The logic monitors for a sequence where a non-loopback network event is followed by the creation of an interactive shell process or a shell spawned by a utility such as socat.

## Recommendation

- Deploy the provided EQL-based detection rule to monitor sequences of network activity and shell process creation.
- Establish baselines for administrative tasks involving interactive shells to reduce false positives.
- Investigate network connection events, particularly those involving external IP addresses that fall outside of your organization's defined internal network ranges.
- Monitor for the use of tools like socat in network troubleshooting and testing to define legitimate usage patterns.
- Isolate hosts where unauthorized shell processes are identified and perform forensic analysis.
