---
brief_id: brief-2026-11-30-esentutl-sam-copy
event_id: brief-2026-11-30-esentutl-sam-copy
revision: 1
activity_at: "2026-11-30T17:12:46Z"
title: 'Microsoft Windows: Credential dumping via esentutl.exe'
slug: 2026-11-esentutl-sam-copy
description: This analytic identifies the misuse of the legitimate Windows system utility esentutl.exe to copy SAM or ntds.dit database files, a technique for credential extraction.
date: "2026-11-30T17:12:46Z"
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
  - credential-access
  - living-off-the-land
vendors:
  - Microsoft
products:
  - Windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1003.002
    technique_name: Security Account Manager
    evidence: The following analytic detects the use of `esentutl.exe` to access credentials stored in the ntds.dit or SAM file.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/esentutl_sam_copy.yml
rules:
  - title: Esentutl SAM Copy
    description: Detects the use of esentutl.exe to access credentials stored in the ntds.dit or SAM file via command-line monitoring.
    platform: sigma
    severity: medium
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview
The analytic detects the use of esentutl.exe to access credentials stored in the ntds.dit or SAM file. This activity is significant as it may indicate an attempt to extract sensitive credential information, a common tactic in lateral movement and privilege escalation.

## Attack Chain
- Technique: T1003.002 (OS Credential Dumping: Security Account Manager)

## Impact
If confirmed malicious, this could allow an attacker to gain unauthorized access to user credentials, potentially compromising the entire network.

## Recommendation
Ensure EDR agents are configured to provide process execution logs that include command-line details. The detection requires logs containing the process GUID, process name, and parent process, mapped to the Processes node of the Endpoint data model.
