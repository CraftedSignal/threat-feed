---
brief_id: brief-2026-12-11-udp-reverse-shell
event_id: brief-2026-12-11-udp-reverse-shell
revision: 1
activity_at: "2026-12-11T12:39:08Z"
title: 'Linux: Potential Reverse Shell via UDP'
slug: 2026-12-udp-reverse-shell
description: This detection rule identifies potential UDP reverse shell activity on Linux by correlating process start, socket syscalls, and outbound network connections.
date: "2026-12-11T12:39:08Z"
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
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Detection logic is defined via EQL; requires environment validation for local tuning.
tags:
  - linux
  - execution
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
    evidence: This detection rule identifies suspicious network traffic patterns associated with UDP reverse shell activity.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1095
    technique_name: Non-Application Layer Protocol
    evidence: An attacker may establish a Linux UDP reverse shell to bypass traditional firewall restrictions and gain remote access to a target system covertly.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/execution_shell_via_udp_cli_utility_linux.toml
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy EQL detection rule to SIEM and tune for environment-specific administrative scripts.
      owner: Detection Engineering
      due: 72h
      evidence: Detection rule a5eb21b7-13cc-4b94-9fe2-29bb2914e037
  hunt_leads:
    - lead: Search for process executions of shell or network utilities followed by socket syscalls to non-local IPs.
      technique_id: T1059
      data_needed:
        - Auditd process_creation logs
        - Socket syscall events
        - Network connection telemetry
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: The rule monitors for correlation between process execve, socket, and connect syscalls.
  mitigation_plan:
    - priority: short_term
      action: Update firewall rules to restrict outbound UDP traffic for unauthorized binaries.
      owner: IT Operations
      addresses: Potential Reverse Shell via UDP
      evidence: Review and update firewall rules to block outbound UDP traffic from unauthorized applications or processes.
---

## Overview
This detection rule monitors Linux systems for suspicious network behavior consistent with UDP-based reverse shells. Attackers use these techniques to bypass firewall restrictions and maintain covert remote access. The rule uses EQL to correlate three distinct events for common shell interpreters or network utilities: a process execution, a subsequent socket syscall indicating a UDP connection, and an outbound connection event to a non-local IP address.

## Attack Chain
1. Initial process execution of a shell or utility (e.g., bash, python, socat).
2. Invocation of a socket syscall indicating the intent to create a UDP socket.
3. Initiation of an egress network connection to an external, non-local destination IP address.

## Recommendation
- Deploy the provided EQL rule to your SIEM environment to monitor for suspicious process-network correlation.
- Baseline common administrative scripts or automation tools that utilize UDP to reduce false positives.
- Investigate triggers by examining process parent-child relationships, command-line arguments, and the destination IP address of the flagged connection.
- Isolate hosts identified in high-confidence alerts and perform forensic analysis for indicators of persistence or unauthorized access.
