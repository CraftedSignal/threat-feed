---
brief_id: brief-2026-11-30-getcurrent-powershell-discovery
event_id: brief-2026-11-30-getcurrent-powershell-discovery
revision: 1
activity_at: "2026-11-30T17:17:32Z"
title: PowerShell usage of System.Security.Principal.WindowsIdentity.GetCurrent method for user discovery
slug: 2026-11-getcurrent-powershell-discovery
description: This detection monitors for PowerShell execution attempting to invoke the .NET WindowsIdentity GetCurrent method, a technique used by adversaries for system discovery and situational awareness.
date: "2026-11-30T17:17:32Z"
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
tags:
  - discovery
  - powershell
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1033
    technique_name: System Owner/User Discovery
    evidence: Adversaries may use this method to identify the logged-in user on a compromised endpoint, aiding in situational awareness and Active Directory discovery.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/getcurrent_user_with_powershell.yml
rules:
  - title: Detect PowerShell GetCurrent User Discovery
    description: Detects PowerShell execution of the .NET System.Security.Principal.WindowsIdentity.GetCurrent method, often used for unauthorized user discovery.
    platform: sigma
    severity: medium
    tactics:
      - discovery
    techniques:
      - T1033
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
  hunt_leads:
    - lead: Search for powershell.exe command lines containing System.Security.Principal.WindowsIdentity or GetCurrent()
      technique_id: T1033
      data_needed:
        - Process command line
        - Parent process information
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Adversaries may use this method to identify the logged-in user on a compromised endpoint.
---

## Overview

Adversaries may use the .NET System.Security.Principal.WindowsIdentity.GetCurrent() method via PowerShell to identify the current user context on a compromised endpoint. This activity is a common step in system and network discovery to aid in further exploitation or lateral movement.

## Impact

Successful execution allows an attacker to gain insights into the logged-in user, facilitating situational awareness and the targeting of specific accounts for privilege escalation or lateral movement within Active Directory environments.

## Recommendation

Detection engineers should implement telemetry gathering to monitor PowerShell command-line arguments for patterns matching 'System.Security.Principal.WindowsIdentity' or 'GetCurrent()'. Integrate these detections into your SIEM using EDR logs mapped to the Endpoint data model.
