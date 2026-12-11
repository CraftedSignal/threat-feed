---
brief_id: brief-2026-11-30-devtunnels-execution
event_id: brief-2026-11-30-devtunnels-execution
revision: 2
activity_at: "2026-12-01T21:13:13Z"
revision_history:
  - revision: 2
    at: "2026-12-01T21:13:13Z"
    checksum: sha256:d957302a7606943ff0e0dd4200a6d23033de75093ec859c906389cd850aa3b2d
    summary: new IOCs
    changed_fields:
      - affected_vendors
      - iocs
      - lastmod
      - references
      - updates
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/command_and_control_devtunnel_host_execution.toml
title: Windows Devtunnels Execution
slug: 2026-11-devtunnels-execution
description: Microsoft Devtunnels, a feature for exposing local development environments to the internet, can be misused by attackers to establish covert communication channels.
date: "2026-11-30T18:08:17Z"
lastmod: "2026-12-01T21:12:44Z"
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
vendors:
  - Microsoft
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
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/command_and_control_devtunnel_host_execution.toml
iocs:
  - type: domain
    value: '*.devtunnels.ms'
  - type: domain
    value: global.rel.tunnels.api.visualstudio.com
ioc_counts:
  domain: 2
rules:
  - title: Windows Devtunnels Execution
    description: Detects the execution of Microsoft devtunnels.exe or the loading of devtunnel.dll.
    platform: sigma
    severity: medium
    data_sources:
      - process_creation
      - windows
rules_count: 1
updates:
  - at: "2026-12-01T21:12:44Z"
    level: L1
    summary: new IOCs
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/command_and_control_devtunnel_host_execution.toml
---

## Overview
Microsoft Devtunnels is a feature within Visual Studio that allows developers to expose their local development environment to the internet via secure, temporary tunnels, enabling external access for testing webhooks, APIs, and other services. While designed for legitimate development purposes, an attacker could exploit this feature to expose a compromised system or service to the internet, creating a covert communication channel that bypasses network security measures.

## Attack Chain
By using Dev Tunnels, the attacker can establish a remote connection to the compromised environment, facilitate data exfiltration, or maintain command-and-control communications while avoiding detection by blending their activities with legitimate development traffic.

## Impact
Misuse of this feature may enable attackers to maintain remote access to a compromised environment, facilitate data exfiltration, or maintain command-and-control communications.

## Recommendation
Detection teams should monitor for the execution of Microsoft devtunnels.exe or the loading of devtunnel.dll. As some legitimate developers may use Microsoft Devtunnels for testing and debugging, it is recommended to filter alerts for approved development environments and users.
