---
brief_id: brief-2026-11-30-getnettcpconnection-powershell
event_id: brief-2026-11-30-getnettcpconnection-powershell
revision: 1
activity_at: "2026-11-30T17:18:04Z"
title: Detect PowerShell Get-NetTcpConnection execution
slug: 2026-11-getnettcpconnection-powershell
description: This analytic identifies the execution of PowerShell with the Get-NetTcpConnection cmdlet, which may indicate an adversary or Red Team performing network reconnaissance.
date: "2026-11-30T17:18:04Z"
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
  - network-reconnaissance
  - powershell
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1049
    technique_name: System Network Connections Discovery
    evidence: Monitoring this activity is significant as it may indicate an adversary or Red Team performing network reconnaissance or situational awareness.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/getnettcpconnection_with_powershell.yml
  - https://attack.mitre.org/techniques/T1049/
  - https://docs.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection?view=windowsserver2019-ps
action_plan:
  hunt_leads:
    - lead: Identify execution of powershell.exe containing the argument 'Get-NetTcpConnection' to discover active TCP network connections, which may indicate network reconnaissance or situational awareness activities.
      technique_id: T1049
      data_needed:
        - Sysmon EventID 1
        - Windows Event Log Security 4688
        - CrowdStrike ProcessRollup2
        - Cisco Endpoint Visibility Module Process Activity
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Monitoring this activity is significant as it may indicate an adversary or Red Team performing network reconnaissance or situational awareness. If confirmed malicious, this activity could allow attackers to map network connections, aiding in lateral movement or further exploitation within the network.
---

## Overview

The `Get-NetTcpConnection` PowerShell cmdlet lists active TCP connections on a system. This analytic detects the execution of `powershell.exe` with the `Get-NetTcpConnection` command using EDR telemetry. 

## Attack Chain

Adversaries or Red Teams may use this command to perform network reconnaissance and situational awareness. This activity facilitates the mapping of network connections to aid in lateral movement or further exploitation.

## Impact

If confirmed malicious, this activity allows attackers to map network connections within a compromised network environment.

## Recommendation

Monitor EDR telemetry for `powershell.exe` command-line arguments containing `Get-NetTcpConnection`. Security teams should review these events, noting that administrators or power users may occasionally perform this action for legitimate system troubleshooting.
