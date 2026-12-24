---
brief_id: brief-2026-12-16-apparmor-parser-abuse
event_id: brief-2026-12-16-apparmor-parser-abuse
revision: 1
activity_at: "2026-12-16T18:21:40Z"
title: AppArmor Profile Added or Replaced
slug: 2026-12-apparmor-parser-abuse
description: This detection identifies invocations of apparmor_parser that may load or replace AppArmor kernel profiles, excluding specific management and diagnostic flags.
date: "2026-12-16T18:21:40Z"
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
tags:
  - defense-evasion
  - linux
  - endpoint
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    subtechnique_id: T1562.001
    subtechnique_name: Disable or Modify Tools
    evidence: Attackers with sufficient privileges may load permissive or malicious policy to weaken application confinement, grant access to otherwise restricted resources, or alter execution behavior.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_apparmor_profile_added_or_replaced.toml
  - https://apparmor.net/man/master/apparmor_parser/
  - https://apparmor.net/man/master/apparmor.d/
action_plan:
  hunt_leads:
    - lead: Identify executions of 'apparmor_parser' that exclude diagnostic, removal, or caching flags, and correlate these with parent process lineage and the source profile path to filter out authorized configuration management.
      technique_id: T1562
      data_needed:
        - process_name
        - process_command_line
        - parent_process_name
        - filesystem_path_access
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Attackers with sufficient privileges may load permissive or malicious policy to weaken application confinement, grant access to otherwise restricted resources, or alter execution behavior.
---

## Overview
The `apparmor_parser` utility is responsible for compiling AppArmor policy and loading it into the kernel. Authorized administrative actions, such as package installations, may use this utility; however, an attacker with root privileges can leverage it to load permissive or malicious policies that weaken application confinement, grant access to restricted resources, or modify execution behavior.

## Attack Chain
- **Tactic**: Defense Evasion (TA0005)
- **Technique**: Impair Defenses (T1562)
- **Sub-technique**: Disable or Modify Tools (T1562.001)
- **Mechanism**: The rule detects executions of `apparmor_parser` that do not include flags associated with diagnostic, removal, or caching operations, thereby capturing the primary load and replacement actions.

## Impact
Successful exploitation allows an attacker with root privileges to bypass security confinement by loading custom or weakened AppArmor policies.

## Recommendation
- Audit process lineage, command line arguments, and the source profile path to determine if the `apparmor_parser` execution corresponds to authorized administrative changes, such as package management or documented policy updates.
- Inspect source policy files for configuration that expands application privileges, including broad file or network access, dangerous capabilities, and complain-mode flags.
- Monitor filesystem activity under `/etc/apparmor.d/` for unauthorized new profiles or local overrides.
- Use AppArmor status tooling to verify that loaded profiles match approved policy baselines.
