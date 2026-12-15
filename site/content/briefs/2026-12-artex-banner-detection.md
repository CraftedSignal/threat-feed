---
brief_id: brief-2026-12-15-artex-banner-detection
event_id: brief-2026-12-15-artex-banner-detection
revision: 1
activity_at: "2026-12-15T16:19:09Z"
title: Windows Process Command Line Section Banner Patterns
slug: 2026-12-artex-banner-detection
description: This detection identifies suspicious command-line patterns involving quoted section banners used by agentic offensive frameworks like ARTEX for output parsing.
date: "2026-12-15T16:19:09Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection rule syntax and logic verified against provided source content
tags:
  - agentic-frameworks
  - endpoint
  - command-line-abuse
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.001
    subtechnique_name: PowerShell
    evidence: The following analytic detects cmd.exe or powershell.exe command lines that contain quoted section banners such as '--- section name ---' or '=== section name ==='
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.003
    subtechnique_name: Windows Command Shell
    evidence: The following analytic detects cmd.exe or powershell.exe command lines that contain quoted section banners such as '--- section name ---' or '=== section name ==='
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_process_command_line_with_section_banner_echo_pattern.yml
  - https://attack.mitre.org/techniques/T1059/001/
  - https://attack.mitre.org/techniques/T1059/003/
  - https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks
  - https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn
rules:
  - title: Detect Suspicious Section Banner Command Line Patterns
    description: Detects cmd.exe or powershell.exe command lines containing quoted section banners used by agentic offensive frameworks such as ARTEX to parse command output.
    platform: sigma
    severity: medium
    tactics:
      - execution
    techniques:
      - T1059.001
      - T1059.003
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
  immediate_actions:
    - action: Deploy the Sigma detection rule to monitor for command-line section banners
      owner: Detection Engineering
      due: 48h
      evidence: Provided by Splunk Security Content
---

## Overview

Analytic identification of command-line activity using quoted section banners, such as '--- section name ---' or "=== section name ==", in cmd.exe or powershell.exe processes. These patterns are observed in agentic offensive frameworks like ARTEX, which chain enumeration commands and insert delimiters to parse multi-command output. This activity may indicate LLM-driven, hands-on-keyboard operations performing host enumeration, credential discovery, or configuration inspection through remote execution channels including WinRM, WMI, or SMB.

## Impact

If confirmed malicious, the observed activity suggests an attacker is performing post-exploitation host enumeration to identify credentials, weak service configurations, and potential privilege escalation paths.

## Recommendation

Deploy the provided detection logic to monitor endpoint process telemetry. Because administrative scripts or interactive command chaining may produce similar banner lines, tune the alert by filtering on known parent processes, authorized users, or specific internal tool output patterns. Investigate alerts by correlating findings with other telemetry associated with the same host and user.
