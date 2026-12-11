---
brief_id: brief-2026-11-30-wmic-dc-discovery
event_id: brief-2026-11-30-wmic-dc-discovery
revision: 1
activity_at: "2026-11-30T17:11:46Z"
title: 'Endpoint: Wmic domain controller discovery monitoring'
slug: 2026-11-wmic-dc-discovery
description: This detection analytic identifies the use of wmic.exe to perform domain controller discovery within a Windows environment, a common activity for adversary situational awareness.
date: "2026-11-30T17:11:46Z"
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
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Manual verification required to tune against environment-specific administrator scripts.
tags:
  - discovery
  - active-directory
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1018
    technique_name: Remote System Discovery
    evidence: This activity is significant because it is commonly used by adversaries and Red Teams for situational awareness and Active Directory discovery.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/domain_controller_discovery_with_wmic.yml
  - https://attack.mitre.org/techniques/T1018/
rules:
  - title: Detect Wmic Domain Controller Discovery
    description: Detects the execution of wmic.exe with command-line arguments indicative of domain controller discovery, a technique used by adversaries for situational awareness.
    platform: sigma
    severity: medium
    tactics:
      - discovery
    techniques:
      - T1018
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
    - action: Deploy the provided detection rule to monitor for suspicious wmic.exe command-line patterns.
      owner: Detection Engineering
      due: 48h
      evidence: Source detection logic.
  hunt_leads:
    - lead: Identify wmic.exe command lines containing AD-related keywords.
      technique_id: T1018
      data_needed:
        - Sysmon Event ID 1
        - Event ID 4688
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Commonly used by adversaries and Red Teams for situational awareness.
---

## Overview

The Splunk ES Content Update (ESCU) team has released an updated analytic designed to identify domain controller discovery activity on Windows endpoints. Adversaries and Red Teams utilize the Windows Management Instrumentation Command-line (WMIC) to query for domain controllers as part of their situational awareness and Active Directory reconnaissance phase. Identifying this behavior allows security teams to detect unauthorized mapping of critical network infrastructure, which is often a precursor to lateral movement or data exfiltration.

## Impact

Successful discovery of domain controllers allows an adversary to map the Active Directory infrastructure, identify high-value targets, and plan subsequent malicious actions.

## Recommendation

Implement the provided detection logic to monitor for process execution of wmic.exe with command-line arguments specifying domain controller address lookups. Ensure EDR telemetry is ingested and mapped to the CIM Endpoint data model, specifically focusing on process names, command-line arguments, and parent process relationships.
