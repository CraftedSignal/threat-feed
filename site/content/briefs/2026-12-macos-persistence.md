---
brief_id: brief-2026-12-15-macos-persistence
event_id: brief-2026-12-15-macos-persistence
revision: 1
activity_at: "2026-12-15T17:36:17Z"
title: MacOS Persistence via Login or Logout Hook
slug: 2026-12-macos-persistence
description: This detection rule identifies potential persistence mechanisms on macOS by monitoring the use of the defaults command to modify LoginHook or LogoutHook configurations.
date: "2026-12-15T17:36:17Z"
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
tags:
  - persistence
  - macos
  - threat-detection
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1037
    technique_name: Boot or Logon Initialization Scripts
    subtechnique_id: T1037.002
    subtechnique_name: Login Hook
    evidence: An adversary may abuse this capability to establish persistence in an environment by inserting code to be executed at login or logout.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/persistence_login_logout_hooks_defaults.toml
  - https://www.virusbulletin.com/uploads/pdf/conference_slides/2014/Wardle-VB2014.pdf
  - https://www.manpagez.com/man/1/defaults/
  - https://attack.mitre.org/techniques/T1037/002/
rules:
  - title: Persistence via Login or Logout Hook
    description: Identifies use of the defaults command to install a login or logoff hook in MacOS. An adversary may abuse this capability to establish persistence in an environment by inserting code to be executed at login or logout.
    platform: sigma
    severity: medium
    tactics:
      - persistence
    techniques:
      - T1037.002
    data_sources:
      - process_creation
      - macos
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy the 'Persistence via Login or Logout Hook' detection rule to the SIEM.
      owner: Detection Engineering
      due: 48h
      evidence: The rule identifies unauthorized persistence attempts using macOS Login/Logout hooks.
---

## Overview

Adversaries may abuse macOS login and logout hooks to maintain persistence by executing malicious scripts during user sessions. This detection rule monitors the usage of the defaults command to write or modify LoginHook or LogoutHook entries. The detection includes exclusions for common legitimate management scripts, such as those used by JAMF, to reduce false positives.

## Impact

Unauthorized persistence mechanisms allow attackers to maintain access to a system across reboots and user logons, potentially facilitating long-term data exfiltration or continued command execution.

## Recommendation

- Deploy the provided detection rule to monitor for unauthorized modifications to login or logout hooks using the defaults command.
- Investigate any alerts to confirm if the script being registered is part of an authorized management tool.
- If an unauthorized hook is identified, remove it using the `defaults delete` command and investigate the associated process and script origin.
- Maintain and update the exclusion list in the detection logic to include all approved management scripts specific to your environment.
