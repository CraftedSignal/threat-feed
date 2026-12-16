---
brief_id: brief-2026-12-16-linux-system-lifecycle-hooks
event_id: brief-2026-12-16-linux-system-lifecycle-hooks
revision: 1
activity_at: "2026-12-16T18:22:05Z"
title: Linux System Lifecycle Hook File Activity
slug: 2026-12-linux-system-lifecycle-hooks
description: This detection identifies potential persistence via file creation or modification within systemd shutdown and sleep hook directories, which adversaries can abuse to execute code during power transitions.
date: "2026-12-16T18:22:05Z"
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
  validation_status: Detection logic mapped directly from supplied rule.
tags:
  - persistence
  - linux
  - systemd
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1546
    technique_name: Event Triggered Execution
    evidence: Adversaries may abuse these lifecycle hooks to establish persistence, stage additional artifacts, or execute commands during periods of reduced visibility.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_linux_system_lifecycle_hook_file_activity.toml
  - https://www.freedesktop.org/software/systemd/man/latest/systemd-shutdown.html
  - https://www.freedesktop.org/software/systemd/man/latest/systemd-suspend.service.html
rules:
  - title: Linux System Lifecycle Hook File Activity
    description: Detects file creation and modification within Linux systemd shutdown and sleep hook directories, identifying potential persistence mechanisms.
    platform: sigma
    severity: low
    tactics:
      - persistence
    techniques:
      - T1546
    data_sources:
      - file_event
      - linux
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Enable file integrity monitoring for /lib/systemd/system-shutdown/ and /lib/systemd/system-sleep/ directories.
      owner: SOC
      due: 48h
      evidence: Rule documentation specifies these paths for detection.
  hunt_leads:
    - lead: Review existing files in systemd shutdown and sleep directories to identify unauthorized or anomalous scripts.
      technique_id: T1546
      data_needed:
        - File listing
        - File creation/modification timestamps
        - File hash/owner
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Systemd hooks are durable event-triggered execution paths; existing unauthorized files may be active.
---

## Overview

Adversaries may establish persistence on Linux systems by creating or modifying scripts within systemd lifecycle hook directories: /lib/systemd/system-shutdown/ and /lib/systemd/system-sleep/. Programs placed in these locations are automatically executed by the system during shutdown, reboot, suspend, or hibernation events. These hooks represent high-value targets for adversaries because they execute at times when standard security instrumentation and logging may be inactive or shutting down, potentially leaving no telemetry for the malicious execution.

## Impact

Successful exploitation allows for persistent execution of unauthorized code during system power-state transitions. This mechanism can be used to stage artifacts, maintain persistence, or execute commands in an environment with limited visibility.

## Recommendation

- Deploy the detection logic below to monitor for file creation or modification in the systemd hook directories.
- Investigate any files added to these paths, verifying package ownership, administrative approval, and script functionality.
- If a suspicious hook is identified, preserve the file and associated audit logs before remediation.
- Remove unauthorized scripts and verify directory permissions to prevent further unauthorized additions.
