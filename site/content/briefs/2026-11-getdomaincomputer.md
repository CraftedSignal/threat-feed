---
brief_id: brief-2026-11-30-getdomaincomputer
event_id: brief-2026-11-30-getdomaincomputer
revision: 1
activity_at: "2026-11-30T17:17:40Z"
title: PowerShell domain enumeration via PowerView
slug: 2026-11-getdomaincomputer
description: This detection identifies the execution of PowerShell commands utilizing the PowerView cmdlet 'Get-DomainComputer', a technique used for Active Directory remote system discovery.
date: "2026-11-30T17:17:40Z"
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
tags:
  - discovery
  - powershell
  - active-directory
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1018
    technique_name: Remote System Discovery
    evidence: This activity is significant as Get-DomainComputer is part of PowerView, a tool often used by adversaries for domain enumeration and situational awareness.
references:
  - https://attack.mitre.org/techniques/T1018/
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/getdomaincomputer_with_powershell.yml
action_plan:
  hunt_leads:
    - lead: Search for process execution of powershell.exe where the command-line arguments contain the string 'Get-DomainComputer' to identify potential domain enumeration using PowerView.
      technique_id: T1018
      data_needed:
        - Sysmon EventID 1
        - Windows Event Log Security 4688
        - CrowdStrike ProcessRollup2
        - Cisco Endpoint Visibility Module Process Activity
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The Get-DomainComputer cmdlet is part of PowerView, a tool often used by adversaries for domain enumeration and situational awareness, facilitating the identification of remote systems (T1018).
---

## Overview
The 'Get-DomainComputer' cmdlet is part of PowerView and is used for domain enumeration and situational awareness. This activity allows attackers to map out the network and identify critical systems.

## Attack Chain
Adversaries execute 'powershell.exe' with arguments containing 'Get-DomainComputer' to facilitate remote system discovery (MITRE ATT&CK T1018).

## Impact
If confirmed malicious, this activity could allow attackers to map out the network, identify critical systems, and plan further attacks, potentially leading to unauthorized access and data exfiltration.

## Recommendation
To implement the detection, ingest logs that contain process GUID, process name, parent process, and full command-line executions. Map these logs to the 'Processes' node of the 'Endpoint' data model using the Splunk Common Information Model (CIM) and appropriate Splunk Technology Add-ons. Administrators or power users may trigger false positives when using PowerView for troubleshooting.
