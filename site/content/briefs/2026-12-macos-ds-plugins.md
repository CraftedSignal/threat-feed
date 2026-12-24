---
brief_id: brief-2026-12-15-macos-ds-plugins
event_id: brief-2026-12-15-macos-ds-plugins
revision: 1
activity_at: "2026-12-15T17:35:53Z"
title: Persistence via DirectoryService Plugin Modification
slug: 2026-12-macos-ds-plugins
description: The DirectoryService daemon on macOS scans and executes bundles located in the DirectoryServices PlugIns directory, which can be abused by adversaries for persistence through the creation or modification of .dsplug files.
date: "2026-12-15T17:35:53Z"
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
vendors:
  - Apple
products:
  - macOS
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547
    technique_name: Boot or Logon Autostart Execution
    evidence: The DirectoryService daemon launches on each system boot and automatically reloads after crash... and can be abused by adversaries to maintain persistence.
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1574
    technique_name: Hijack Execution Flow
    evidence: The DirectoryService daemon... scans and executes bundles that are located in the DirectoryServices PlugIns folder.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/persistence_directory_services_plugins_modification.toml
  - https://blog.chichou.me/2019/11/21/two-macos-persistence-tricks-abusing-plugins/
action_plan:
  hunt_leads:
    - lead: Identify file creation or modification events occurring within the /Library/DirectoryServices/PlugIns/ directory, specifically targeting files with the .dsplug extension, to detect unauthorized autostart persistence mechanisms.
      technique_id: T1547
      data_needed:
        - file_path
        - file_name
        - action_type
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The DirectoryService daemon launches on each system boot and automatically reloads after crash... and can be abused by adversaries to maintain persistence.
    - lead: Perform a baseline inventory and audit of files currently residing in /Library/DirectoryServices/PlugIns/ to identify unexpected .dsplug bundles that could be hijacked to execute arbitrary code during the daemon's scanning process.
      technique_id: T1574
      data_needed:
        - file_path
        - file_name
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: The DirectoryService daemon... scans and executes bundles that are located in the DirectoryServices PlugIns folder.
---

## Overview
The DirectoryService daemon on macOS launches on each system boot and automatically reloads after a crash. It scans and executes bundles located in the DirectoryServices PlugIns folder. Adversaries can abuse this mechanism to maintain persistence by creating or modifying .dsplug files within this directory.

## Attack Chain
Adversaries with the necessary privileges can place a malicious .dsplug file or modify an existing one in the `/Library/DirectoryServices/PlugIns/` directory. Upon the next system boot or DirectoryService daemon reload, the malicious bundle is scanned and executed.

## Impact
Successful exploitation allows adversaries to maintain persistence on the affected macOS system. The source does not specify the privilege level at which these plugins execute.

## Recommendation
- Monitor file modification events within `/Library/DirectoryServices/PlugIns/`.
- Investigate modifications to .dsplug files to determine if they are unauthorized.
- Remove unauthorized or malicious .dsplug files and restart the DirectoryService daemon via `sudo launchctl stop com.apple.DirectoryServices` followed by `sudo launchctl start com.apple.DirectoryServices`.
