---
brief_id: brief-2026-12-15-macos-smb-mount
event_id: brief-2026-12-15-macos-smb-mount
revision: 1
activity_at: "2026-12-15T17:35:14Z"
title: Attempt to Mount SMB Share via Command Line
slug: 2026-12-macos-smb-mount
description: This rule identifies the use of built-in macOS command-line tools to mount SMB network shares, a technique potentially used for lateral movement.
date: "2026-12-15T17:35:14Z"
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
  - macos
  - lateral-movement
  - detection
affected_os:
  - macos
mitre_ttps:
  - tactic_id: TA0008
    tactic_name: Lateral Movement
    technique_id: T1021
    technique_name: Remote Services
    subtechnique_id: T1021.002
    subtechnique_name: SMB/Windows Admin Shares
    evidence: Adversaries may use valid accounts to interact with a remote network share using SMB.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/lateral_movement_mounting_smb_share.toml
  - https://www.freebsd.org/cgi/man.cgi?mount_smbfs
  - https://ss64.com/osx/mount.html
action_plan:
  hunt_leads:
    - lead: Identify execution of macOS command-line utilities including mount_smbfs, open, mount, and osascript that initiate connections to SMB network shares, while filtering for established exceptions like Google Drive.
      technique_id: T1021
      data_needed:
        - Process execution logs
        - Command line arguments
        - Parent process ID
        - User context
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Adversaries may use valid accounts to interact with a remote network share using SMB.
---

## Overview
Adversaries may use valid accounts to interact with remote network shares using the SMB protocol to move laterally within a network. This rule monitors for the execution of macOS utilities such as mount_smbfs, open, mount, and osascript to mount SMB volumes. The detection logic includes an exception for the Google Drive application to reduce false positives.

## Attack Chain
Adversaries use valid accounts to interact with remote network shares via SMB, using built-in macOS commands to mount volumes as part of lateral movement.

## Impact
Unauthorized access to shared resources within a network.

## Recommendation
- Deploy the provided detection logic to monitor for suspicious SMB mounting activity on macOS endpoints.
- Review the parent process and user context of triggered alerts to distinguish between authorized administrative/user activity and unauthorized lateral movement.
- Configure exclusions for known-benign automated processes, such as enterprise backup solutions or specific testing environments, to reduce noise.
- Monitor network-level traffic to identify connections to unusual or untrusted SMB endpoints.
