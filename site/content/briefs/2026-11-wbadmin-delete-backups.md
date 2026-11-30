---
brief_id: brief-2026-11-30-wbadmin-delete-backups
event_id: brief-2026-11-30-wbadmin-delete-backups
revision: 1
activity_at: "2026-11-30T17:45:42Z"
title: 'Microsoft Windows: wbadmin system backup deletion detection'
slug: 2026-11-wbadmin-delete-backups
description: This analytic detects the execution of the Windows utility wbadmin.exe with arguments intended to delete system backups or catalogs, a common technique used by ransomware to prevent recovery.
date: "2026-11-30T17:45:42Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
tags:
  - ransomware
  - impact
  - endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1490
    technique_name: Inhibit System Recovery
    evidence: This activity is significant because it is commonly used by ransomware to prevent recovery by deleting system backups.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/wbadmin_delete_system_backups.yml
  - https://attack.mitre.org/techniques/T1490/
  - https://thedfirreport.com/2020/10/08/ryuks-return/
rules:
  - title: WBAdmin Delete System Backups
    description: Detects execution of wbadmin.exe with arguments indicating the deletion of catalogs or backups.
    platform: sigma
    severity: high
    tactics:
      - impact
    techniques:
      - T1490
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview
The provided analytic detects the execution of wbadmin.exe with flags that delete backup files, specifically targeting catalog or system state backups. This activity is commonly used by ransomware to prevent recovery. 

## Attack Chain
Attackers utilize wbadmin.exe to delete system backups, a technique mapped to MITRE ATT&CK T1490 (Inhibit System Recovery).

## Impact
If confirmed malicious, this action could severely hinder recovery efforts, leading to prolonged downtime and potential data loss.

## Recommendation
To implement this detection, ensure ingestion of logs containing process GUID, process name, and complete command-line executions from EDR agents, Sysmon (EventID 1), Windows Event Log Security (4688), or other supported visibility modules. Normalize these fields using the Splunk Common Information Model (CIM) to map to the 'Processes' node of the 'Endpoint' data model.
