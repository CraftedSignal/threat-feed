---
brief_id: brief-2026-12-16-apparmor-file-activity
event_id: brief-2026-12-16-apparmor-file-activity
revision: 1
activity_at: "2026-12-16T18:21:35Z"
title: Linux AppArmor configuration file modifications
slug: 2026-12-apparmor-file-activity
description: This rule detects unauthorized creation or modification of AppArmor policy files, local overrides, and profile-state links under /etc/apparmor.d/ which may be used to weaken system confinement.
date: "2026-12-16T18:21:35Z"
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
qa_status:
  verdict: pass
  validation_status: Detection rule logic reviewed against source, requires environment-specific tuning.
tags:
  - defense-evasion
  - linux
  - apparmor
  - fim
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    subtechnique_id: T1562.001
    subtechnique_name: Disable or Modify Tools
    evidence: Adversaries may create or replace policy files to weaken confinement, grant additional access to a compromised application, or prepare an unauthorized profile for loading.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_apparmor_configuration_file_activity.toml
  - https://apparmor.net/man/master/apparmor.d/
  - https://apparmor.net/profiles/Policy_Layout/
action_plan:
  priority: monitor_or_close
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Implement the provided file modification detection logic in the SIEM.
      owner: Detection Engineering
      due: 72h
      evidence: Source provides EQL query for detecting file creation and change events in /etc/apparmor.d/.
  hunt_leads:
    - lead: Investigate unauthorized modification of AppArmor profiles via file integrity monitoring logs.
      technique_id: T1562.001
      data_needed:
        - File system modification events
        - Process command line arguments
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Review the affected path, file operation, owner, mode, hash, responsible process, parent process, user, and timestamp.
---

## Overview

Adversaries may attempt to modify, replace, or create new AppArmor profiles, abstractions, tunables, local overrides, and state links located within the /etc/apparmor.d/ directory. This activity is used to weaken mandatory access controls, grant unauthorized access to applications, or stage malicious profiles for loading via `apparmor_parser`. Legitimate updates performed by package managers are excluded from this detection logic.

## Recommendation

- Deploy the provided EQL rule to detect non-package manager file modifications within /etc/apparmor.d/.
- Validate all observed file modifications against known configuration management and package installation workflows.
- Investigate any files created or modified in `disable/` or `force-complain/` subdirectories to determine which application profiles have been affected.
- Monitor for subsequent executions of `apparmor_parser` or interactions with AppArmor load/replace interfaces following policy file changes.
- Isolate and verify host integrity if unauthorized changes to AppArmor confinement are detected.
