---
brief_id: brief-2026-12-15-macos-calendar-persistence
event_id: brief-2026-12-15-macos-calendar-persistence
revision: 1
activity_at: "2026-12-15T17:36:33Z"
title: 'macOS: Suspicious Calendar File Modification'
slug: 2026-12-macos-calendar-persistence
description: This rule identifies suspicious modifications to macOS calendar files by unusual processes, which adversaries may use to achieve persistence via event-triggered execution.
date: "2026-12-15T17:36:33Z"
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
  likelihood: likely
tags:
  - persistence
  - macos
  - endpoint
affected_os:
  - macos
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1546
    technique_name: Event Triggered Execution
    evidence: Adversaries may create a custom calendar notification procedure to execute a malicious program at a recurring interval to establish persistence.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/persistence_suspicious_calendar_modification.toml
  - https://labs.reversec.com/posts/2020/10/operationalising-calendar-alerts-persistence-on-macos
  - https://github.com/FSecureLABS/CalendarPersist
  - https://github.com/D00MFist/PersistentJXA/blob/master/CalendarPersist.js
action_plan:
  hunt_leads:
    - lead: Identify non-standard processes modifying .ics files within the ~/Library/Calendars directory, specifically filtering out paths associated with System apps or pre-authorized Applications to identify unauthorized persistence mechanisms.
      technique_id: T1546
      data_needed:
        - file.path
        - process.executable
        - event.action
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries may create a custom calendar notification procedure to execute a malicious program at a recurring interval to establish persistence.
---

## Overview
Adversaries can manipulate calendar (.ics) files on macOS to trigger events at recurring intervals, which can be leveraged to execute programs to establish persistence. This detection rule identifies unusual processes modifying calendar files within the ~/Library/Calendars directory, excluding known legitimate applications.

## Attack Chain
Adversaries modify calendar files to include custom notification procedures. When processed by the system, these notifications can trigger the execution of specified programs, allowing for recurring, persistent execution.

## Impact
Successful exploitation allows an adversary to maintain persistence by leveraging the operating system's built-in calendar alert functionality.

## Recommendation
- Deploy the provided detection rule to monitor for unauthorized modifications to calendar files.
- Investigate process execution paths that trigger this rule to confirm if they are unauthorized.
- Audit calendar file modifications against known system update cycles and legitimate backup or synchronization software activity.
- Terminate unauthorized processes identified as modifying calendar files and restore files from known good backups.
