---
brief_id: brief-2026-12-01-cisco-secure-endpoint-encoded-scripts
event_id: brief-2026-12-01-cisco-secure-endpoint-encoded-scripts
revision: 1
activity_at: "2026-12-01T09:23:34Z"
title: 'Cisco Secure Endpoint: Correlated detection of encoded script staging and execution'
slug: 2026-12-cisco-secure-endpoint-encoded-scripts
description: This analytic correlates Cisco Secure Endpoint Behavioral Protection Threat Detection alerts to identify a sequence involving an encoded file download, certutil decoding, and hidden PowerShell execution.
date: "2026-12-01T09:23:34Z"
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
  - staged-payload
  - behavioral-analysis
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: This analytic detects a PowerShell download command writing an encoded file.
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1140
    technique_name: Deobfuscate/Decode Files or Information
    evidence: a certutil decode command naming that file and a decoded script
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.001
    technique_name: PowerShell
    evidence: and a later hidden PowerShell execution alert naming the decoded script.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/cisco_secure_endpoint___encoded_script_decode_and_run.yml
  - https://docs.amp.cisco.com/en/SecureEndpoint/Secure%20Endpoint%20User%20Guide.pdf
  - https://attack.mitre.org/techniques/T1105/
  - https://attack.mitre.org/techniques/T1140/
  - https://attack.mitre.org/techniques/T1059/001/
rules:
  - title: Cisco Secure Endpoint - Encoded Script Decode and Run
    description: This analytic correlates Cisco Secure Endpoint Behavioral Protection alerts to detect a PowerShell download command writing an encoded file, a certutil decode command naming that file and a decoded script, and a later hidden PowerShell execution alert naming the decoded script.
    platform: sigma
    severity: medium
    data_sources:
      - threat_detection
      - windows
rules_count: 1
---

## Overview
This analytic correlates Cisco Secure Endpoint Behavioral Protection alerts on Windows endpoints to identify a staged payload sequence. By linking events via endpoint GUID, parent process GUID, and a 300-second timing window, the logic detects the writing of an encoded file, subsequent decoding via certutil, and later execution of the decoded PowerShell script.

## Attack Chain
1. Download of an encoded file via PowerShell.
2. Decoding of the file using certutil.
3. Execution of the decoded script via a hidden PowerShell process.

## Impact
This sequence is indicative of a staged payload delivery. The final execution status depends on the Behavioral Protection mode (e.g., 'Protect' mode may kill the process). Analysts should verify the outcome of each alert by examining `bp_data.audit` and `bp_data.details.actions` to determine if a task was registered, a process completed, or a file transfer succeeded.

## Recommendation
Review the identified process chain in Cisco Secure Endpoint for the associated endpoint and parent process. Investigate the source URL, account, and deployment change records to distinguish between malicious activity and authorized deployment workflows.
