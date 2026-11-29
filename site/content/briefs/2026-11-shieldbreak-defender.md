---
brief_id: brief-2026-11-29-shieldbreak-defender
event_id: brief-2026-11-29-shieldbreak-defender
revision: 1
activity_at: "2026-11-29T02:41:40Z"
title: 'Windows Defender: ShieldBreak exploit privilege escalation'
slug: 2026-11-shieldbreak-defender
description: The ShieldBreak exploit targets Windows Defender by loading mpclient.dll from non-standard directories to weaponize Defender's scanning API for local privilege escalation.
date: "2026-11-29T02:41:40Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic adapted from provided Splunk ES Content structure.
tags:
  - privilege-escalation
  - endpoint
  - windows
vendors:
  - Microsoft
products:
  - Windows Defender
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: If confirmed malicious, this activity indicates an attempt to weaponize Windows Defender's own scanning pipeline for local privilege escalation.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_defender_mpclient_dll_loaded_by_non_defender_process.yml
  - https://www.cyderes.com/howler-cell/rogueplanet-windows-zero-day
  - https://www.threatlocker.com/blog/nightmareeclipse-releases-new-poc-shieldbreak-exploits-same-weakness-as-rogueplanet
rules:
  - title: Detect Windows Defender MpClient.dll Loaded by Non-Defender Process
    description: Detects mpclient.dll being loaded by a process not part of the Windows Defender platform originating from common user-writable locations. This behavior is associated with the ShieldBreak exploit.
    platform: sigma
    severity: high
    tactics:
      - privilege_escalation
    techniques:
      - T1068
    data_sources:
      - image_load
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy Sigma rule to detect suspicious loading of mpclient.dll.
      owner: Detection Engineering
      due: 48h
      evidence: Source detection criteria provided for ShieldBreak mitigation.
  hunt_leads:
    - lead: Search for unusual process paths loading mpclient.dll in existing Sysmon data.
      technique_id: T1068
      data_needed:
        - Sysmon Event ID 7
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Source analytic identifies mpclient.dll loading as a vector for ShieldBreak exploit.
---

## Overview

The ShieldBreak exploit leverages a race condition within the Windows Defender platform. By manually loading the Windows Defender client API library (mpclient.dll) from an unauthorized process, the exploit invokes Defender's scanning APIs (IOAV, MpScan) against an object-manager path. This action is part of an exploit targeting the placeholder-hydration behavior of Windows Defender, ultimately leading to local privilege escalation.

## Impact

Successful exploitation allows an attacker to achieve local privilege escalation by weaponizing the Windows Defender scanning pipeline against attacker-controlled content.

## Recommendation

Detection engineers should monitor for unauthorized loading of mpclient.dll, specifically when the loading process originates from user-writable or temporary directories.

- Deploy the provided detection logic to identify processes loading mpclient.dll from suspicious paths such as AppData, Temp, and ProgramData.
- Verify the behavior of legitimate security or third-party monitoring tools that may rely on the Windows Defender client API, as these may trigger false positives.
- Ensure endpoints are configured to log image-load events (e.g., Sysmon Event ID 7) targeting mpclient.dll.
