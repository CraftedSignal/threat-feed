---
brief_id: brief-2026-11-30-windows-dns-enumeration
event_id: brief-2026-11-30-windows-dns-enumeration
revision: 1
activity_at: "2026-11-30T18:09:25Z"
title: 'Windows: dnscmd.exe DNS record enumeration'
slug: 2026-11-windows-dns-enumeration
description: Adversaries, including those attributed to Sandworm and Volt Typhoon, use the native dnscmd.exe utility to perform network reconnaissance by enumerating DNS records.
date: "2026-11-30T18:09:25Z"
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
tags:
  - reconnaissance
  - endpoint
  - living-off-the-land
vendors:
  - Microsoft
products:
  - Windows Server
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0043
    tactic_name: Reconnaissance
    technique_id: T1590.002
    technique_name: DNS
    evidence: The following analytic detects the use of the dnscmd.exe command to enumerate DNS records.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_dns_gather_network_info.yml
rules:
  - title: Detect Windows DNS record enumeration via dnscmd.exe
    description: Detects the use of dnscmd.exe to enumerate DNS records, which is a technique for network reconnaissance.
    platform: sigma
    severity: medium
    tactics:
      - reconnaissance
    techniques:
      - T1590.002
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the provided Sigma rule or corresponding EDR detection to monitor dnscmd.exe usage.
      owner: Detection Engineering
      due: 48h
      evidence: Source documentation identifying dnscmd.exe /enumrecords as a reconnaissance technique.
  hunt_leads:
    - lead: Identify baseline administrative usage of dnscmd.exe in the environment to refine alerting and reduce false positives.
      technique_id: T1590.002
      data_needed:
        - Endpoint process logs for dnscmd.exe
        - User context associated with process execution
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: The source identifies that network administrators can legitimately execute this command.
---

## Overview

Adversaries frequently use the built-in Windows utility 'dnscmd.exe' to perform network reconnaissance. By executing the tool with the '/enumrecords' argument, attackers can map internal network infrastructure, identify critical assets, and plan subsequent malicious actions. This technique is documented as a common 'living-off-the-land' behavior used by advanced actors such as Sandworm and Volt Typhoon to facilitate targeted operations. 

## Impact

Unauthorized enumeration of DNS records allows an attacker to gain visibility into the internal network topology, potentially leading to the identification of critical servers and services, which facilitates data exfiltration or lateral movement. 

## Recommendation

Monitor endpoint process creation telemetry for instances of 'dnscmd.exe' containing the command-line argument '/enumrecords'. Because this tool may be used by network administrators for legitimate maintenance, it is recommended to baseline typical usage and exclude known administrative paths or accounts from alerts. Implement detection using EDR telemetry that captures full command-line strings and parent process details.
