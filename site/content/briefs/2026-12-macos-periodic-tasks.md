---
brief_id: brief-2026-12-15-macos-periodic-tasks
event_id: brief-2026-12-15-macos-periodic-tasks
revision: 1
activity_at: "2026-12-15T17:36:22Z"
title: 'macOS: Potential Persistence via Periodic Tasks'
slug: 2026-12-macos-periodic-tasks
description: This detection rule identifies unauthorized modification or creation of macOS periodic task configuration files, which attackers can abuse to establish persistence.
date: "2026-12-15T17:36:22Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - persistence
  - macos
  - threat-detection
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1053
    technique_name: Scheduled Task/Job
    subtechnique_id: T1053.003
    subtechnique_name: Cron
    evidence: Adversaries may abuse periodic tasks to execute malicious code or maintain persistence.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/persistence_periodic_tasks_file_modify.toml
  - https://opensource.apple.com/source/crontabs/crontabs-13/private/etc/defaults/periodic.conf.auto.html
  - https://www.oreilly.com/library/view/mac-os-x/0596003706/re328.html
rules:
  - title: Potential Persistence via Periodic Tasks
    description: Detects modification of macOS periodic task configuration files, which may indicate an attacker attempting to establish persistence.
    platform: sigma
    severity: low
    tactics:
      - persistence
    techniques:
      - T1053.003
    data_sources:
      - file_event
      - macos
rules_count: 1
action_plan:
  priority: monitor_or_close
  immediate_actions:
    - action: Deploy detection rule to flag file modifications in /private/etc/periodic/ directories
      owner: Detection Engineering
  hunt_leads:
    - lead: Identify recent modifications to system-level configuration files in /private/etc/periodic/
      technique_id: T1053.003
      data_needed:
        - file_event telemetry
        - event.action
        - file.path
        - user.name
        - process.name
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Adversaries may abuse periodic tasks to execute malicious code or maintain persistence.
---

## Overview

Adversaries may abuse macOS periodic tasks to maintain persistence or execute malicious code at scheduled intervals. The Elastic detection rule monitors for modifications to default system configuration files associated with periodic maintenance, including files in /private/etc/periodic/ and /private/etc/periodic.conf.

## Impact

Unauthorized modifications to these configuration files can allow an attacker to execute arbitrary commands with the privileges of the periodic task scheduler, potentially leading to persistent access on the compromised system.

## Recommendation

Deploy the provided detection logic to identify unauthorized modifications to system maintenance configurations. Investigate any file integrity events against /private/etc/periodic/* or periodic.conf, particularly those initiated by unexpected processes or user accounts. Maintain a baseline of legitimate system administrative scripts and updates to minimize false positives.
