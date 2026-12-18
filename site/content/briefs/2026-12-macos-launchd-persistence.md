---
brief_id: brief-2026-12-15-macos-launchd-persistence
event_id: brief-2026-12-15-macos-launchd-persistence
revision: 1
activity_at: "2026-12-15T17:35:32Z"
title: 'macOS: Launch Service Creation and Loading Detection'
slug: 2026-12-macos-launchd-persistence
description: Detects potential persistence attempts on macOS by identifying the sequence of file changes resulting in a launch service registration followed by immediate loading via launchctl.
date: "2026-12-15T17:35:32Z"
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
  - persistence
  - macos
  - endpoint
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1543
    technique_name: Create or Modify System Process
    subtechnique_id: T1543.001
    subtechnique_name: Launch Agent
    evidence: An adversary can establish persistence by installing a new launch agent that executes at login by using launchd or launchctl to load a plist into the appropriate directories.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1569
    technique_name: System Services
    subtechnique_id: T1569.001
    subtechnique_name: Launchctl
    evidence: The detection rule identifies such activities by monitoring file changes in Launch Agent directories and subsequent immediate loading via launchctl.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/persistence_creation_change_launch_agents_file.toml
  - https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html
action_plan:
  hunt_leads:
    - lead: Identify sequences where a file event categorized as a launch agent/daemon creation is followed within 30 seconds by a 'launchctl' process execution using 'load' or 'bootstrap' arguments, excluding known administrative paths like JAMF.
      technique_id: T1543
      data_needed:
        - logs-endpoint.events.file
        - logs-endpoint.events.process
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: An adversary can establish persistence by installing a new launch agent that executes at login by using launchd or launchctl to load a plist into the appropriate directories.
    - lead: Hunt for command-line execution of 'launchctl' utilizing 'load' or 'bootstrap' immediately following a file system write operation to a LaunchAgent or LaunchDaemon directory.
      technique_id: T1569
      data_needed:
        - logs-endpoint.events.process
        - logs-endpoint.events.file
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: The detection rule identifies such activities by monitoring file changes in Launch Agent directories and subsequent immediate loading via launchctl, indicating potential unauthorized persistence attempts.
---

## Overview
An adversary can establish persistence by installing a new launch agent that executes at login by using launchd or launchctl to load a plist into the appropriate directories. This rule identifies such activities by monitoring file changes in launch directories and subsequent immediate loading via launchctl.

## Attack Chain
1. Persistence: An adversary creates or modifies a Launch Agent plist file.
2. Execution: The adversary uses launchctl to load or bootstrap the service.

## Impact
Successful exploitation allows an adversary to establish persistence on a macOS system, enabling malicious code to execute automatically at user login.

## Recommendation
- Deploy the provided detection logic to monitor for the specified sequence of file system actions and process executions.
- Review identified events to determine if the Launch Agent modification occurred in system or user directories.
- Inspect the contents of the associated plist files for unexpected or unauthorized configurations.
- Investigate process execution details for the launchctl command, including the user context and parent process.
- Exclude known legitimate administrative tools, such as JAMF, from the detection logic if they trigger false positives.
