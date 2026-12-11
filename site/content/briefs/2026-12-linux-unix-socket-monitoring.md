---
brief_id: brief-2026-12-11-linux-unix-socket-monitoring
event_id: brief-2026-12-11-linux-unix-socket-monitoring
revision: 1
activity_at: "2026-12-11T12:39:16Z"
title: 'Linux: Unix socket inter-process communication monitoring'
slug: 2026-12-linux-unix-socket-monitoring
description: This detection monitors for the suspicious use of tools like netcat, socat, and curl to interface with Unix sockets, a technique potentially used by adversaries to enumerate applications or establish covert communication channels.
date: "2026-12-11T12:39:16Z"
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
  likelihood: likely
tags:
  - linux
  - execution
  - threat-detection
affected_os:
  - linux
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1559
    technique_name: Inter-Process Communication
    evidence: Adversaries may attempt to communicate with local Unix sockets to enumerate application details, find vulnerabilities/configuration mistakes and potentially escalate privileges or set up malicious communication channels via Unix sockets for inter-process communication to attempt to evade detection.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/execution_unix_socket_communication.toml
rules:
  - title: Unix Socket Connection
    description: Monitors for suspicious use of netcat, socat, or curl to interface with Unix sockets.
    platform: sigma
    severity: low
    data_sources:
      - process_creation
      - linux
rules_count: 1
action_plan:
  priority: monitor_or_close
  mitigation_plan:
    - priority: short_term
      action: Isolate the affected host to prevent lateral movement or data exfiltration.
    - priority: short_term
      action: Terminate suspicious processes identified.
    - priority: medium_term
      action: Reset credentials and review permissions for affected accounts.
---

## Overview
This rule monitors for inter-process communication (IPC) via Unix sockets. Adversaries may attempt to communicate with local Unix sockets to enumerate application details, identify vulnerabilities or configuration mistakes, and potentially escalate privileges or set up malicious communication channels to evade detection.

## Attack Chain
Adversaries utilize networking utilities, specifically `netcat`, `socat`, or `curl`, to interact with Unix sockets. This activity is monitored by inspecting process names and command-line arguments to identify suspicious socket connections.

## Impact
Unauthorized use of Unix sockets can allow for application probing, identification of security weaknesses, or the establishment of covert channels on the local host.

## Recommendation
- Investigate process execution details (netcat, socat, curl) and arguments to verify legitimacy.
- Check user context and process lineage for signs of privilege escalation.
- Correlate with other logs for indicators of broader attack patterns.
- Establish whitelists for known legitimate services (e.g., libvirt) and administrative scripts to minimize false positives.
