---
brief_id: brief-2026-11-30-rundll32-shimcache-flush
event_id: brief-2026-11-30-rundll32-shimcache-flush
revision: 1
activity_at: "2026-11-30T17:39:36Z"
title: Windows Rundll32 Anti-Forensic ShimCache Flush
slug: 2026-11-rundll32-shimcache-flush
description: Detection of rundll32 command-line usage to execute the ShimFlushCache function, an anti-forensic technique used to clear application execution artifacts.
date: "2026-11-30T17:39:36Z"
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
qa_status:
  verdict: pass
  validation_status: Detection logic tested against supplied test datasets.
tags:
  - defense-evasion
  - anti-forensics
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1112
    technique_name: Modify Registry
    evidence: This activity is significant because clearing the shim cache is an anti-forensic technique aimed at evading detection and removing forensic artifacts.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/rundll32_shimcache_flush.yml
  - https://blueteamops.medium.com/shimcache-flush-89daff28d15e
rules:
  - title: Detect Rundll32 ShimCache Flush
    description: Detects the use of rundll32 to execute the ShimFlushCache function in apphelp.dll, a technique used to clear execution history.
    platform: sigma
    severity: medium
    tactics:
      - defense-evasion
    techniques:
      - T1112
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
    - action: Deploy Sigma rule to monitor for rundll32 ShimFlushCache execution
      owner: Detection Engineering
      due: 48h
      evidence: Detection rule documented in the brief based on EDR process telemetry.
  hunt_leads:
    - lead: Search historical process execution logs for rundll32 usage with apphelp.dll,ShimFlushCache arguments.
      technique_id: T1112
      data_needed:
        - Endpoint process creation events
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: The source identifies this specific command-line pattern as an anti-forensic technique.
---

## Overview
This analytic identifies the execution of a suspicious rundll32 command line intended to clear the Windows ShimCache. Attackers use this technique to remove forensic artifacts related to executed applications, which can hinder incident response and investigation efforts. The activity involves calling the ShimFlushCache function within the apphelp.dll module.

## Impact
Clearing the ShimCache removes evidence of previous application execution, which prevents defenders from using these artifacts to determine the scope of compromise or identify the initial access vectors or persistence mechanisms.

## Recommendation
- Deploy the provided detection logic to monitor for process executions involving rundll32 and the 'ShimFlushCache' argument.
- Ensure EDR agents are capturing full command-line arguments to maintain visibility into this activity.
- Investigate any hosts where this command is observed to determine if it was executed by an attacker attempting to cover their tracks.
- Use the provided drilldown searches in the SIEM to review risk events and associated telemetry for the affected host and user.
