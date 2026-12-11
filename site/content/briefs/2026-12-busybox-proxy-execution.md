---
brief_id: brief-2026-12-09-busybox-proxy-execution
event_id: brief-2026-12-09-busybox-proxy-execution
revision: 1
activity_at: "2026-12-09T12:16:30Z"
title: Suspicious Command Execution via Busybox Proxy
slug: 2026-12-busybox-proxy-execution
description: This rule detects the execution of Busybox using command line arguments capable of spawning shells or establishing network connections, particularly when initiated from suspicious or writable locations.
date: "2026-12-09T12:16:30Z"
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
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
    evidence: This technique can be used to execute commands while attempting to evade detection.
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    evidence: An intruder can drop a script or binary in /tmp or /dev/shm, then run Busybox sh with /dev/tcp, nc, or openssl to establish a reverse shell
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1218
    technique_name: System Binary Proxy Execution
    evidence: This rule flags Busybox being used as a proxy to launch shells or make outbound connections on Linux
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/execution_busybox_unusual_execution.toml
action_plan:
  hunt_leads:
    - lead: Search for Busybox command-line arguments containing network-related strings like '/dev/tcp', '/dev/udp', 'nc', 'netcat', 'ncat', 'openssl', or 'ssl_client' initiated from suspicious parent directories.
      technique_id: T1071
      data_needed:
        - process.command_line
        - process.parent.executable
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An intruder can drop a script... then run Busybox sh with /dev/tcp, nc, or openssl to establish a reverse shell.
    - lead: Monitor for process executions where 'busybox' is the primary binary used to invoke other shell-capable commands or network tools, specifically flagging when the parent process name starts with a hidden dot ('.').
      technique_id: T1218
      data_needed:
        - process.name
        - process.parent.name
        - process.command_line
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: This rule flags Busybox being used as a proxy to launch shells or make outbound connections on Linux, a common way to hide command execution behind a trusted multi-call binary.
---

## Overview
This rule detects the use of Busybox as a proxy to launch shells or make outbound connections on Linux. An intruder can drop a script or binary in a directory such as /tmp or /dev/shm, then use Busybox to execute commands or establish reverse shells to evade detection.

## Attack Chain
1. An intruder drops a script or binary in a writable or ephemeral location such as /tmp or /dev/shm.
2. The script or binary executes, invoking the Busybox multi-call binary.
3. Busybox is used as a proxy to launch shells or establish network connections via tools such as nc, openssl, or /dev/tcp.

## Impact
This technique allows for the execution of arbitrary commands, the establishment of reverse shells, and potential command and control activity, which may lead to unauthorized system access.

## Recommendation
- Reconstruct the execution chain around the Busybox invocation to identify the initiating script or binary, the user or service account involved, and whether the parent came from a writable or ephemeral location.
- Retrieve and analyze any files or command artifacts referenced in the invocation.
- Review adjacent host activity for follow-on behavior consistent with staging or hands-on-keyboard access.
- Pivot to network telemetry from the same host and time window to determine whether Busybox or its descendants established outbound sessions.
- Confirm whether the behavior is expected for the asset type, container image, or embedded tooling in use. Isolate the host and collect volatile evidence if the activity is not explained.
- Harden the environment by restricting Busybox execution to approved administrative use, mounting temporary directories with noexec where feasible, and limiting unnecessary outbound egress.
