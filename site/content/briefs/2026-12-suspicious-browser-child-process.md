---
brief_id: brief-2026-12-01-suspicious-browser-child-process
event_id: brief-2026-12-01-suspicious-browser-child-process
revision: 1
activity_at: "2026-12-01T15:11:07Z"
title: Suspicious Browser Child Process on macOS
slug: 2026-12-suspicious-browser-child-process
description: This rule identifies suspicious child processes spawned by web browsers on macOS, which may indicate browser-based exploitation.
date: "2026-12-01T15:11:07Z"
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
  - Endpoint
  - macOS
  - Threat Detection
  - Initial Access
  - Execution
vendors:
  - Apple
  - Google
  - Microsoft
  - Mozilla
  - Opera Software
products:
  - com.apple.WebKit.WebContent
  - Firefox
  - Google Chrome
  - Google Chrome Helper
  - Microsoft Edge
  - Opera
  - Safari
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1189
    technique_name: Drive-by Compromise
    evidence: Adversaries may gain access to a system through a user visiting a website over the normal course of browsing.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Adversaries may execute malicious scripts or commands by spawning child processes from browsers, leveraging scripting languages or command-line tools.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/execution_initial_access_suspicious_browser_childproc.toml
  - https://objective-see.com/blog/blog_0x43.html
  - https://fr.slideshare.net/codeblue_jp/cb19-recent-apt-attack-on-crypto-exchange-employees-by-heungsoo-kang
action_plan:
  hunt_leads:
    - lead: Search for macOS process lineage where a web browser (Chrome, Safari, Firefox, Opera, Edge) acts as the direct parent to command-line interpreters (sh, bash, zsh, etc.) or scripting/network utilities (python, perl, php, curl, wget, osascript), excluding known browser extension activity.
      technique_id: T1059
      data_needed:
        - process.parent.name
        - process.name
        - process.command_line
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Adversaries may execute malicious scripts or commands by spawning child processes from browsers, leveraging scripting languages or command-line tools.
    - lead: Identify suspicious child processes spawned by browser processes that contain network exfiltration or discovery flags (e.g., curl, wget, whoami, pwd) within the command line, which may indicate a drive-by compromise resulting in immediate secondary command execution.
      technique_id: T1189
      data_needed:
        - process.parent.name
        - process.name
        - process.command_line
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries may gain access to a system through a user visiting a website over the normal course of browsing.
    - lead: Hunt for instances of browser-spawned child processes, particularly osascript, python, or shell interpreters, following the browser process tree, which could signify successful exploitation of client-side browser vulnerabilities.
      technique_id: T1203
      data_needed:
        - process.parent.name
        - process.name
        - process.command_line
      priority: high
      confidence: medium
      disposition: convert_to_detection
      evidence: With this technique, the user's web browser is typically targeted for exploitation.
---

## Overview
This detection rule identifies the execution of a suspicious browser child process on macOS. Adversaries may gain access to a system or execute code through a user visiting a website by targeting the browser for exploitation.

## Attack Chain
- Initial Access: Adversaries target a user through a website visit.
- Execution: Adversaries leverage the browser to execute malicious scripts or commands by spawning child processes.

## Impact
Successful exploitation may allow an adversary to gain access to a system or execute unauthorized commands with the privileges of the user running the browser.

## Recommendation
Deploy the provided detection rule to monitor for unusual child processes spawned by web browsers. Review findings to filter out legitimate administrative activities or software updates, and ensure the latest security patches are applied to the browser and operating system.
