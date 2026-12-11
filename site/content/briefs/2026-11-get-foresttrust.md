---
brief_id: brief-2026-11-30-get-foresttrust
event_id: brief-2026-11-30-get-foresttrust
revision: 1
activity_at: "2026-11-30T17:16:51Z"
title: Active Directory Domain Trust Reconnaissance via Get-ForestTrust
slug: 2026-11-get-foresttrust
description: Adversaries use the Get-ForestTrust PowerShell cmdlet to perform reconnaissance on Active Directory domain trust relationships, a tactic used to support lateral movement and privilege escalation.
date: "2026-11-30T17:16:51Z"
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
  validation_status: Detection logic defined based on provided tool documentation.
tags:
  - reconnaissance
  - active-directory
  - powershell
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1482
    technique_name: Domain Trust Discovery
    evidence: The following analytic detects the execution of the Get-ForestTrust command via PowerShell, commonly used by adversaries to gather domain trust information.
    confidence_band: high
references:
  - https://powersploit.readthedocs.io/en/latest/Recon/Get-ForestTrust/
  - https://github.com/redcanaryco/atomic-red-team/blob/388942adbd9641f4dfdcf079d7efe9a75ec0ac43/atomics/T1482/T1482.yaml#L130
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/get_foresttrust_with_powershell.yml
rules:
  - title: Detect Get-ForestTrust Execution
    description: Detects the use of the Get-ForestTrust command via PowerShell or Command Prompt, which indicates potential domain trust discovery.
    platform: sigma
    severity: medium
    tactics:
      - discovery
    techniques:
      - T1482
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
    - action: Deploy Sigma rule to identify Get-ForestTrust execution.
      owner: Detection Engineering
      due: 48h
      evidence: Source identifies this as a primary TTP for domain discovery.
  hunt_leads:
    - lead: Investigate PowerShell execution patterns for discovery commandlets.
      technique_id: T1482
      data_needed:
        - Sysmon Event ID 1
        - Process command line arguments
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: The source identifies this specific cmdlet as a key indicator of Active Directory reconnaissance.
---

## Overview

The Get-ForestTrust PowerShell cmdlet is a known tool used by adversaries to enumerate Active Directory domain trust information. This activity is a hallmark of internal network reconnaissance, intended to map trust relationships between domains. Mapping these trusts can enable an attacker to identify potential paths for lateral movement and privilege escalation. While often used by administrators, execution by non-administrative users or through suspicious process chains should be scrutinized.

## Impact

Successful execution allows an adversary to map the Active Directory environment, identifying trust boundaries that may be exploited to move laterally between domains or elevate privileges. This activity typically precedes broader compromise efforts.

## Recommendation

Detection teams should monitor process execution for command lines containing 'get-foresttrust' initiated via powershell.exe or cmd.exe. Ensure that endpoint logs (such as Sysmon Event ID 1 or Windows Security Event ID 4688) are ingested into the SIEM and mapped to the Endpoint data model. Investigations should prioritize alerts where this command is executed by non-privileged accounts or in unusual user contexts.
