---
brief_id: brief-2026-12-15-macos-admin-addition
event_id: brief-2026-12-15-macos-admin-addition
revision: 1
activity_at: "2026-12-15T17:36:48Z"
title: 'macOS: Potential Admin Group Account Addition'
slug: 2026-12-macos-admin-addition
description: This detection identifies attempts to add an account to the admin group via the macOS command line using dscl or dseditgroup.
date: "2026-12-15T17:36:48Z"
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
tags:
  - 'Domain: Endpoint'
  - 'OS: macOS'
  - 'Use Case: Threat Detection'
  - 'Tactic: Privilege Escalation'
  - 'Data Source: Elastic Defend'
  - 'Platform: macOS'
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1078
    technique_name: Valid Accounts
    evidence: |-
      [[rule.threat.technique]]
      id = "T1078"
      name = "Valid Accounts"
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.007
    subtechnique_name: Additional Local or Domain Groups
    evidence: |-
      [[rule.threat.technique]]
      id = "T1098"
      name = "Account Manipulation"
      [[rule.threat.technique.subtechnique]]
      id = "T1098.007"
      name = "Additional Local or Domain Groups"
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/privilege_escalation_local_user_added_to_admin.toml
  - https://managingosx.wordpress.com/2010/01/14/add-a-user-to-the-admin-group-via-command-line-3-0/
action_plan:
  hunt_leads:
    - lead: Search process creation events for 'dscl' or 'dseditgroup' utilities executed with arguments like '-a' or '-append' targeting the '/Groups/admin' path to identify unauthorized account privilege escalation.
      technique_id: T1078
      data_needed:
        - process_creation_events
        - command_line_arguments
        - parent_process_name
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Adversaries may use the dscl or dseditgroup utilities to add an account to the admin group. The detection identifies these attempts by monitoring process creation events for these utilities when invoked with arguments indicating an attempt to append an account (e.g., -a or -append) to the /Groups/admin group.
---

## Overview
Identifies attempts to add an account to the admin group via the command line. This could be an indication of privilege escalation activity.

## Attack Chain
Adversaries may use the `dscl` or `dseditgroup` utilities to add an account to the admin group. The detection identifies these attempts by monitoring process creation events for these utilities when invoked with arguments indicating an attempt to append an account (e.g., "-a" or "-append") to the "/Groups/admin" group. The rule excludes activity originating from several authorized management services, including Jamf, JumpCloud, Addigy, Microsoft Intune, Mosyle, Kandji, Iru, FileWave, NinjaRMM, Tanium, and the Elevate24 helper.

## Impact
Adversaries may perform privilege escalation by adding accounts to admin groups, gaining unauthorized elevated access.

## Recommendation
Deploy the detection rule to monitor for unauthorized admin group modifications. Review alerts to confirm if the `dscl` or `dseditgroup` execution was an unauthorized attempt to escalate privileges. Ensure that environment-specific management tools are included in the exclusion list to minimize false positives.
