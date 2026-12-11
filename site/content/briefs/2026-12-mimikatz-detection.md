---
brief_id: brief-2026-12-02-mimikatz-detection
event_id: brief-2026-12-02-mimikatz-detection
revision: 1
activity_at: "2026-12-02T05:16:40Z"
title: Windows Mimikatz binary execution detection
slug: 2026-12-mimikatz-detection
description: This analytic identifies the execution of the credential-dumping utility Mimikatz by monitoring process names and original file metadata on Windows endpoints.
date: "2026-12-02T05:16:40Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - credential-dumping
  - endpoint
  - windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1003
    technique_name: OS Credential Dumping
    evidence: This activity is significant because Mimikatz is a widely used tool for extracting authentication credentials, posing a severe security risk.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_mimikatz_binary_execution.yml
  - https://www.cisa.gov/uscert/sites/default/files/publications/aa22-320a_joint_csa_iranian_government-sponsored_apt_actors_compromise_federal%20network_deploy_crypto%20miner_credential_harvester.pdf
  - https://www.varonis.com/blog/what-is-mimikatz
  - https://media.defense.gov/2023/May/24/2003229517/-1/-1/0/CSA_Living_off_the_Land.PDF
rules:
  - title: Detect Windows Mimikatz Binary Execution
    description: Detects the execution of mimikatz.exe or any file where the original file name is set to mimikatz.exe
    platform: sigma
    severity: high
    tactics:
      - credential_access
    techniques:
      - T1003
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the detection rule for Mimikatz binary execution to the SIEM
      evidence: Detection rule is designed to identify credential harvesting activity
  hunt_leads:
    - lead: Search for unusual process names associated with credential dumping tools
      technique_id: T1003
      data_needed:
        - Sysmon Event ID 1
        - Windows Security Event ID 4688
      evidence: The analytic monitors process names and original file names for Mimikatz usage.
---

## Overview
This detection rule identifies the execution of the native mimikatz.exe binary or renamed binaries identified by the original file name property. Mimikatz is a credential dumping tool used to extract sensitive authentication data from system memory.

## Attack Chain
Mimikatz is a widely used tool for extracting authentication credentials, posing a severe security risk. The detection focuses on EDR telemetry capturing process creation events.

## Impact
If confirmed malicious, this activity enables attackers to obtain credentials, escalate privileges, and move laterally across the network, leading to potential data breaches and system compromise.

## Recommendation
- Deploy the provided logic to your EDR telemetry feed to identify credential dumping activity.
- Ensure EDR agents are correctly mapping telemetry to the CIM Endpoint data model to facilitate the detection of both process names and original file names.
- Investigate alerts triggered by this detection to differentiate between authorized security testing and unauthorized credential harvesting.
