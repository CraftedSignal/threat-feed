---
brief_id: brief-2026-11-30-windows-inheritance-abuse
event_id: brief-2026-11-30-windows-inheritance-abuse
revision: 1
activity_at: "2026-11-30T18:12:54Z"
title: Detecting ICACLS Permission Inheritance Re-enablement
slug: 2026-11-windows-inheritance-abuse
description: This detection monitors for the use of the ICACLS command with the /inheritance:e flag, a technique that can be used by adversaries to override restrictive file permissions.
date: "2026-11-30T18:12:54Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass
tags:
  - defense-evasion
  - windows
  - endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1222.001
    technique_name: Windows File and Directory Permissions Modification
    subtechnique_id: T1222.001
    subtechnique_name: Windows File and Directory Permissions Modification
    evidence: This analytic detects the enabling of permission inheritance using ICACLS.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_file_and_directory_permissions_enable_inheritance.yml
  - https://www.splunk.com/en_us/blog/security/-applocker-rules-as-defense-evasion-complete-analysis.html
rules:
  - title: Detect ICACLS Permission Inheritance Enablement
    description: Detects the use of icacls.exe, cacls.exe, or xcacls.exe with the /inheritance:e flag to re-enable permission inheritance on files or directories.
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
    - action: Deploy detection rule for ICACLS inheritance modification to production SIEM.
      owner: Detection Engineering
      due: 48h
      evidence: Analytic provided by Splunk ES content.
  hunt_leads:
    - lead: Identify rare administrative use of icacls.exe /inheritance:e across the enterprise.
      technique_id: T1222.001
      data_needed:
        - Endpoint Process Creation Logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Analytic indicates this behavior can signal unauthorized override of restrictive permissions.
---

## Overview

Security teams can monitor for the enabling of permission inheritance using the ICACLS utility, a behavior associated with potential defense evasion. The command flag /inheritance:e is used to restore inherited permissions from a parent directory. While commonly used for legitimate administrative purposes or software maintenance, this capability may be leveraged by attackers to remove custom access controls that protect sensitive files.

## Impact

Adversaries may use this technique to reset file system permissions, potentially exposing protected directories or files to unauthorized users or processes. This behavior has been linked to activity involving crypto stealers and unauthorized RMM tool abuse.

## Recommendation

- Deploy the detection logic to monitor command-line executions of 'icacls.exe', 'cacls.exe', and 'xcacls.exe' using the '/inheritance:e' flag.
- Review alerts for the user and process context to distinguish between legitimate administrative task automation and unauthorized activity.
- Establish baselines for administrative accounts and scripts that frequently modify file permissions to reduce false positives.
