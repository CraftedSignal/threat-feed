---
brief_id: brief-2026-12-02-macos-file-discovery
event_id: brief-2026-12-02-macos-file-discovery
revision: 1
activity_at: "2026-12-02T13:25:21Z"
title: MacOS File and Directory Discovery
slug: 2026-12-macos-file-discovery
description: Detection logic for identifying the use of common MacOS system utilities for file and directory discovery.
date: "2026-12-02T13:25:21Z"
type: advisory
types:
  - advisory
severities:
  - informational
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "3"
  rating: B3
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic verified against SigmaHQ upstream source
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1083
    technique_name: File and Directory Discovery
    evidence: Detects usage of system utilities to discover files and directories
    confidence_band: high
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/macos/process_creation/proc_creation_macos_file_and_directory_discovery.yml
rules:
  - title: Detect File and Directory Discovery on MacOS
    description: Detects the execution of system utilities frequently used for file and directory discovery on MacOS.
    platform: sigma
    severity: informational
    tactics:
      - discovery
    techniques:
      - T1083
    data_sources:
      - process_creation
      - macos
rules_count: 1
action_plan:
  priority: monitor_or_close
  owners:
    - Detection Engineering
  immediate_actions:
    - action: Deploy Sigma rule 089dbdf6-b960-4bcc-90e3-ffc3480c20f6 to monitor MacOS process behavior
      owner: Detection Engineering
      due: 48h
      evidence: SigmaHQ rule source content
---

## Overview

This brief provides detection logic for identifying activity involving common system utilities on MacOS that may be used for file and directory discovery. The Sigma rule monitors for the execution of binaries including file, ls, find, mdfind, and tree, which can be leveraged to enumerate filesystem contents.

## Recommendation

Deploy the provided Sigma detection rule to monitor process creation telemetry on MacOS endpoints. Given that these utilities are frequently used for legitimate administrative tasks, detections should be treated as informational and tuned to filter out known baseline administrative activity.
