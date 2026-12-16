---
brief_id: brief-2026-12-16-systemd-socket-shell
event_id: brief-2026-12-16-systemd-socket-shell
revision: 1
activity_at: "2026-12-16T18:22:17Z"
title: 'Linux systemd: Unauthorized interactive shell via socket activation'
slug: 2026-12-systemd-socket-shell
description: This detection identifies potential network backdoors where systemd socket activation is abused to spawn an interactive shell for incoming network connections.
date: "2026-12-16T18:22:17Z"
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
  likelihood: likely
vendors:
  - freedesktop.org
products:
  - systemd
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1543
    technique_name: Create or Modify System Process
    subtechnique_id: T1543.002
    subtechnique_name: Systemd Service
    evidence: An adversary may configure that service to launch an interactive shell with its standard input and output bound to the socket, creating an on-demand network backdoor managed by PID 1.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
    evidence: This rule correlates a connection accepted by systemd with an interactive shell started directly by systemd shortly afterward.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_systemd_socket_interactive_shell.toml
rules:
  - title: Interactive Shell Spawned via systemd Socket Activation
    description: Detects systemd accepting an inbound network connection and shortly afterward spawning an interactive Unix shell, which may indicate abuse of systemd socket activation.
    platform: sigma
    severity: medium
    tactics:
      - execution
      - persistence
    techniques:
      - T1059.004
      - T1543.002
    data_sources:
      - process_creation
      - linux
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the provided Sigma/EQL detection rules for systemd socket activity.
      owner: Detection Engineering
      due: 48h
      evidence: The source identifies this as an EQL detection rule.
  hunt_leads:
    - lead: Audit systemd unit directories for recent modifications to .socket and .service files.
      technique_id: T1543.002
      data_needed:
        - File modification logs
        - systemctl status logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Examine recently created or modified .socket, .service, and template unit files in system and user unit directories.
---

## Overview

Systemd socket units can listen for network connections and trigger associated services upon connection. Adversaries can abuse 'accept-mode' socket activation to configure a service that launches an interactive shell with standard input and output bound to the incoming network socket, effectively creating an on-demand network backdoor managed by PID 1. This rule detects the correlation of a network connection accepted by the systemd process followed immediately by the execution of an interactive Unix shell (such as bash, zsh, or sh) spawned by systemd.

## Attack Chain

1. Attacker creates or modifies a systemd `.socket` unit file and a corresponding `.service` unit file on a Linux host.
2. Attacker enables the new socket unit, causing systemd to listen on the configured port.
3. Attacker connects to the listening port over the network.
4. Systemd accepts the incoming connection.
5. Systemd instantiates the associated service, spawning an interactive shell.
6. Attacker interacts with the shell to execute arbitrary commands on the target host.

## Recommendation

- Deploy the provided detection rule to monitor for unusual interactive shell processes spawned as children of the systemd process.
- Periodically audit systemd unit files, specifically looking for `.socket` and `.service` configurations that bind network ports to shell execution (e.g., `ExecStart` spawning a shell).
- Restrict administrative access to systemd configuration directories, including `/etc/systemd/system/` and user-specific unit paths.
- Investigate any unexpected processes spawned by PID 1 that maintain active network connections.
