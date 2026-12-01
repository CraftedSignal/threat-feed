---
brief_id: brief-2026-12-01-linux-root-chown
event_id: brief-2026-12-01-linux-root-chown
revision: 1
activity_at: "2026-12-01T21:11:47Z"
title: Linux Change File Owner To Root
slug: 2026-12-linux-root-chown
description: This analytic detects chown or chgrp commands that attempt to assign a file or directory to the root user or group on Linux.
date: "2026-12-01T21:11:47Z"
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
products:
  - Splunk Cloud
  - Splunk Enterprise
  - Splunk Enterprise Security
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1222.002
    technique_name: Linux and Mac File and Directory Permissions Modification
    evidence: This analytic detects chown or chgrp commands that attempt to assign a file or directory to the root user or group on Linux.
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1222.002
    technique_name: Linux and Mac File and Directory Permissions Modification
    evidence: This analytic detects chown or chgrp commands that attempt to assign a file or directory to the root user or group on Linux.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/linux_change_file_owner_to_root.yml
  - https://unix.stackexchange.com/questions/101073/how-to-change-permissions-from-root-user-to-all-users
  - https://askubuntu.com/questions/617850/changing-from-user-to-superuser
rules:
  - title: Linux Change File Owner To Root
    description: This analytic detects chown or chgrp commands that attempt to assign a file or directory to the root user or group on Linux using process creation telemetry.
    platform: sigma
    severity: medium
    techniques:
      - T1222.002
    data_sources:
      - process_creation
      - linux
rules_count: 1
---

## Overview
This detection identifies `chown` or `chgrp` commands that attempt to assign a file or directory to the root user or group on Linux. It uses process creation telemetry (Sysmon for Linux EventID 1) to check the command line for root or the numeric ID 0. The detection does not confirm whether the ownership change succeeded.

## Attack Chain
- Technique: Linux and Mac File and Directory Permissions Modification (T1222.002)

## Impact
Attackers may attempt to modify file or directory ownership to gain unauthorized access, maintain persistence, or facilitate privilege escalation.

## Recommendation
Investigate the target file, parent process, and user context to distinguish routine administrative activities - such as package installations or configuration management scripts - from unauthorized changes.
