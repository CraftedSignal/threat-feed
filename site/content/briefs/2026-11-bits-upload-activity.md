---
brief_id: brief-2026-11-30-bits-upload-activity
event_id: brief-2026-11-30-bits-upload-activity
revision: 1
activity_at: "2026-11-30T17:58:49Z"
title: 'Microsoft Windows: BITS Upload Activity Detection'
slug: 2026-11-bits-upload-activity
description: This analytic detects explicit BITS upload configuration via BITSAdmin or PowerShell to identify potential abuse of BITS for remote file transfer.
date: "2026-11-30T17:58:49Z"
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
  - bits
  - exfiltration
  - living-off-the-land
  - endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1197
    technique_name: BITS Jobs
    evidence: Adversaries can abuse BITS to send collected files to remote infrastructure.
    confidence_band: high
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1048
    technique_name: Exfiltration Over Alternative Protocol
    evidence: Adversaries can abuse BITS to send collected files to remote infrastructure.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_bits_upload_activity.yml
  - https://securelist.com/chafer-used-remexi-malware/89538/
  - https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bitsadmin-create
  - https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bitsadmin-transfer
  - https://learn.microsoft.com/en-us/powershell/module/bitstransfer/start-bitstransfer
action_plan:
  hunt_leads:
    - lead: Identify instances of bitsadmin.exe using /create or /transfer flags in conjunction with /upload or /upload-reply, or PowerShell processes executing Start-BitsTransfer with the -TransferType parameter set to Upload or UploadReply.
      technique_id: T1197
      data_needed:
        - Sysmon EventID 1
        - Windows Event Log Security 4688
        - CrowdStrike ProcessRollup2
        - Cisco Endpoint Visibility Module Process Activity
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Adversaries can abuse BITS to send collected files to remote infrastructure.
    - lead: Search for process execution patterns involving BITS tools (bitsadmin.exe, PowerShell Start-BitsTransfer) configured for file upload operations, which may indicate unauthorized data movement over the Background Intelligent Transfer Service.
      technique_id: T1048
      data_needed:
        - Sysmon EventID 1
        - Windows Event Log Security 4688
        - CrowdStrike ProcessRollup2
        - Cisco Endpoint Visibility Module Process Activity
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries can abuse BITS to send collected files to remote infrastructure.
---

## Overview

The Background Intelligent Transfer Service (BITS) is a Windows service used to transfer files. Adversaries can abuse this service to send collected files to remote infrastructure. This analytic detects explicit BITS upload configuration through BITSAdmin (/Create or /Transfer with /Upload or /Upload-Reply) or PowerShell Start-BitsTransfer (with -TransferType Upload or UploadReply).

## Attack Chain

- The attacker configures a BITS job to upload data to a remote destination using built-in Windows utilities.
- Telemetry from EDR agents monitoring process creation is analyzed for the specified command-line flags.

## Impact

Adversaries can abuse BITS to send collected files to remote infrastructure, potentially masquerading as legitimate administrative activity.

## Recommendation

- Implement detection by ingesting logs containing process GUIDs, process names, parent processes, and full command-line executions into an EDR or security platform.
- Map logs to the 'Processes' node of the 'Endpoint' data model using the Splunk Common Information Model (CIM).
- Investigate flagged activity to differentiate malicious exfiltration from legitimate administrative tasks such as diagnostics or file publishing.
