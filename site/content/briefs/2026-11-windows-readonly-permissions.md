---
brief_id: brief-2026-11-30-windows-readonly-permissions
event_id: brief-2026-11-30-windows-readonly-permissions
revision: 1
activity_at: "2026-11-30T18:12:45Z"
title: Windows File and Directory Permissions Modification Detection
slug: 2026-11-windows-readonly-permissions
description: This detection identifies the use of built-in Windows utilities to set file or directory permissions to read-only, a technique often used to tamper with security controls or protect malicious files.
date: "2026-11-30T18:12:45Z"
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
  validation_status: Detection logic defined based on known Windows utility behavior.
tags:
  - defense-evasion
  - endpoint
  - permissions-modification
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1222.001
    technique_name: Windows File and Directory Permissions Modification
    evidence: Attackers may employ this technique to tamper with security controls or protect malicious files from modification, which is mapped to MITRE ATT&CK technique T1222.001 (File and Directory Permissions Modification).
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_file_and_directory_enable_readonly_permissions.yml
  - https://www.splunk.com/en_us/blog/security/-applocker-rules-as-defense-evasion-complete-analysis.html
rules:
  - title: Detect Windows File or Directory Read-Only Permission Modification
    description: Detects use of icacls, cacls, or xcacls to grant read-only permissions on files or directories, which may indicate defensive control tampering.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1222.001
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the provided Sigma rule and tune for administrative baselines.
      owner: Detection Engineering
      due: 48h
      evidence: Search logic uses established TTPs for file permission modification.
  hunt_leads:
    - lead: Investigate unusual process execution of icacls.exe on sensitive system directories.
      technique_id: T1222.001
      data_needed:
        - Endpoint Process Logs
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: The activity involves native utilities performing security-sensitive modifications.
---

## Overview

The detection identifies instances where Windows utilities `icacls.exe`, `cacls.exe`, or `xcacls.exe` are used to modify filesystem access control lists (ACLs) to grant read-only access. By monitoring command-line executions that assign read permissions while explicitly omitting write or execute attributes, defenders can track potential tampering with security configurations.

## Impact

Adversaries may use this technique to restrict access to malicious files, preventing security software or administrators from modifying or deleting them, or to weaken existing system security controls.

## Recommendation

Deploy the provided Sigma rule to your SIEM to monitor for unauthorized modification of file permissions. Tune the detection to account for legitimate administrative activity or deployment scripts that configure restricted access to specific folders.
