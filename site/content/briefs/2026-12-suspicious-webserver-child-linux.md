---
brief_id: brief-2026-12-19-suspicious-webserver-child-linux
event_id: brief-2026-12-19-suspicious-webserver-child-linux
revision: 1
activity_at: "2026-12-19T14:20:46Z"
title: Suspicious Web Server Child Process - Linux
slug: 2026-12-suspicious-webserver-child-linux
description: This rule detects potentially suspicious child processes spawned by Linux web server processes which may indicate webshell activity or remote code execution.
date: "2026-12-19T14:20:46Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: roughly even chance
tags:
  - attack.initial-access
  - attack.persistence
  - attack.t1190
  - attack.t1505.003
affected_os:
  - linux
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: This may indicate webshell activity or successful remote code execution (RCE) via exploitation of a public-facing application.
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1505
    technique_name: Server Software Component
    subtechnique_id: T1505.003
    subtechnique_name: Web Shell
    evidence: This may indicate webshell activity or successful remote code execution (RCE) via exploitation of a public-facing application.
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/linux/process_creation/proc_creation_lnx_susp_webserver_child_process.yml
  - https://www.acunetix.com/blog/articles/web-shells-101-using-php-introduction-web-shells-part-2/
  - https://media.defense.gov/2020/Jun/09/2002313081/-1/-1/0/CSI-DETECT-AND-PREVENT-WEB-SHELL-MALWARE-20200422.PDF
  - https://www.huntress.com/blog/php2shell-leaked-critical-php-vulnerabilities
rules:
  - title: Suspicious Web Server Child Process - Linux
    description: Detects suspicious child processes spawned by web server processes. This may indicate webshell activity or successful remote code execution (RCE) via exploitation of a public-facing application.
    platform: sigma
    severity: high
    tactics:
      - initial-access
      - persistence
    techniques:
      - T1190
      - T1505.003
    data_sources:
      - process_creation
      - linux
rules_count: 1
---

## Overview
This detection identifies suspicious child processes spawned by various Linux web server applications. The execution of shell interpreters or administrative utilities by a web server process is often indicative of post-exploitation activity, such as webshell usage or command execution following a successful exploit against a public-facing application.

## Attack Chain
- Initial Access/Persistence: An attacker may leverage a vulnerability in a public-facing application (T1190) or install a webshell (T1505.003) to execute commands under the context of the web server service.

## Impact
This activity may indicate unauthorized command execution, system enumeration, or the establishment of persistent backdoors.

## Recommendation
Monitor process creation events for web server parent processes spawning shell interpreters or administrative tools. The rule should be tuned to account for legitimate operational tasks where web applications might legitimately invoke system commands.
