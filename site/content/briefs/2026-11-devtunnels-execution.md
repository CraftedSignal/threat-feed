---
brief_id: brief-2026-11-30-devtunnels-execution
event_id: brief-2026-11-30-devtunnels-execution
revision: 1
activity_at: "2026-11-30T18:08:17Z"
title: Windows Devtunnels Execution
slug: 2026-11-devtunnels-execution
description: Microsoft Devtunnels, a feature for exposing local development environments to the internet, can be misused by attackers to establish covert communication channels.
date: "2026-11-30T18:08:17Z"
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
  - endpoint
  - command-and-control
products:
  - Microsoft Devtunnels
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1090
    technique_name: Proxy
    evidence: By using Dev Tunnels, the attacker can establish a remote connection to the compromised environment, facilitate data exfiltration, or maintain command-and-control communications.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_devtunnels_execution.yml
  - https://blueteamops.medium.com/detecting-dev-tunnels-16f0994dc3e2
rules:
  - title: Windows Devtunnels Execution
    description: Detects the execution of Microsoft devtunnels.exe or the loading of devtunnel.dll.
    platform: sigma
    severity: medium
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview
Microsoft Devtunnels is a feature within Visual Studio that allows developers to expose their local development environment to the internet via secure, temporary tunnels, enabling external access for testing webhooks, APIs, and other services. While designed for legitimate development purposes, an attacker could exploit this feature to expose a compromised system or service to the internet, creating a covert communication channel that bypasses network security measures.

## Attack Chain
By using Dev Tunnels, the attacker can establish a remote connection to the compromised environment, facilitate data exfiltration, or maintain command-and-control communications while avoiding detection by blending their activities with legitimate development traffic.

## Impact
Misuse of this feature may enable attackers to maintain remote access to a compromised environment, facilitate data exfiltration, or maintain command-and-control communications.

## Recommendation
Detection teams should monitor for the execution of Microsoft devtunnels.exe or the loading of devtunnel.dll. As some legitimate developers may use Microsoft Devtunnels for testing and debugging, it is recommended to filter alerts for approved development environments and users.
