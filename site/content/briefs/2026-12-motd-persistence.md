---
brief_id: brief-2026-12-11-motd-persistence
event_id: brief-2026-12-11-motd-persistence
revision: 1
activity_at: "2026-12-11T12:40:00Z"
title: Linux Message-of-the-Day (MOTD) Script Execution
slug: 2026-12-motd-persistence
description: Adversaries may create malicious files within the /etc/update-motd.d/ directory to execute processes upon SSH or serial connections.
date: "2026-12-11T12:40:00Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
tags:
  - persistence
  - linux
  - ssh
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1037
    technique_name: Boot or Logon Initialization Scripts
    evidence: Adversaries may create malicious MOTD files that grant them persistence onto the target every time a user connects to the system by executing a backdoor script or command.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: This rule detects the execution of potentially malicious processes through the MOTD utility.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_message_of_the_day_execution.toml
  - https://pberba.github.io/security/2022/02/06/linux-threat-hunting-for-persistence-initialization-scripts-and-shell-configuration/#10-boot-or-logon-initialization-scripts-motd
action_plan:
  hunt_leads:
    - lead: Identify suspicious process execution trees where the immediate parent is a file located within the '/etc/update-motd.d/' directory, excluding known benign MOTD utilities like 'system-crash-notification'.
      technique_id: T1037
      data_needed:
        - process.parent.executable
        - process.name
        - process.args
        - host.os.type
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Adversaries may create malicious MOTD files that grant them persistence onto the target every time a user connects to the system by executing a backdoor script or command.
    - lead: Search for command-line execution patterns involving interpreters (bash, python, perl, ruby, lua, etc.) or network utilities (nc, ncat, telnet) spawned from the MOTD directory, specifically looking for common persistence or remote access flags (e.g., shell spawns, socket connections, or unusual binary locations).
      technique_id: T1059
      data_needed:
        - process.name
        - process.args
        - process.parent.executable
      priority: high
      confidence: medium
      disposition: convert_to_detection
      evidence: This rule detects the execution of potentially malicious processes through the MOTD utility, including use of shells and scripting interpreters to perform tasks.
---

## Overview
Linux systems utilize scripts in the /etc/update-motd.d/ directory to display information to users upon login via SSH or serial connection. Adversaries may abuse this by placing malicious files in this directory to gain persistence, as these scripts execute when a user connects to the system.

## Attack Chain
An adversary with sufficient privileges to create or modify files in /etc/update-motd.d/ can ensure that arbitrary commands or scripts are executed whenever a user authenticates via SSH or a serial connection.

## Impact
Successful exploitation allows for the execution of backdoor scripts or commands with root privileges each time a user connects to the system.

## Recommendation
Monitor the /etc/update-motd.d/ directory for unauthorized file creation or modification. Investigate any suspicious processes spawned by files within this directory.
