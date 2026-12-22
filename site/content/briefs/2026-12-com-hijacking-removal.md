---
brief_id: brief-2026-12-22-com-hijacking-removal
event_id: brief-2026-12-22-com-hijacking-removal
revision: 1
activity_at: "2026-12-22T16:23:22Z"
title: Detection of Potential COM Hijacking Registry Key Removal
slug: 2026-12-com-hijacking-removal
description: This detection monitors for the deletion of shell open command registry keys, a behavior potentially used by attackers to remove traces of Component Object Model (COM) hijacking.
date: "2026-12-22T16:23:22Z"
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
  - persistence
  - defense-impairment
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1112
    technique_name: Modify Registry
    evidence: These registry keys might have been used for COM hijacking activities by a threat actor or an attacker and the deletion could indicate steps to remove its tracks.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1112
    technique_name: Modify Registry
    evidence: These registry keys might have been used for COM hijacking activities by a threat actor or an attacker and the deletion could indicate steps to remove its tracks.
    confidence_band: high
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/windows/registry/registry_delete/registry_delete_removal_com_hijacking_registry_key.yml
rules:
  - title: Detect Removal of COM Hijacking Registry Keys
    description: Detects the deletion of entries in "*\\shell\\open\\command" registry keys which may indicate an attacker cleaning up after COM hijacking persistence.
    platform: sigma
    severity: medium
    tactics:
      - defense-impairment
      - persistence
    techniques:
      - T1112
    data_sources:
      - registry_delete
      - windows
rules_count: 1
action_plan:
  priority: monitor_or_close
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the detection rule for registry deletions to identify potential cleanup activity
      owner: Detection Engineering
  hunt_leads:
    - lead: Identify registry deletions under any key ending in shell\open\command
      technique_id: T1112
      data_needed:
        - Registry Delete events
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Detects any deletion of entries in ".*\\shell\\open\\command" registry keys.
---

## Overview

The removal of registry keys under the path ".*\\shell\\open\\command" can indicate an attempt to conceal evidence of persistent COM hijacking. While legitimate software updates and uninstallation processes frequently perform these deletions, this activity is also a documented technique for adversaries attempting to clear their tracks or modify system execution flows.

## Recommendation

- Deploy the provided Sigma rule to monitor registry deletion events in high-security environments.
- Baseline common administrative and uninstaller activities to create filters for your specific environment, as standard software management operations are the primary source of false positives.
- Prioritize alerts originating from processes that are not standard system binaries or known legitimate installers.
