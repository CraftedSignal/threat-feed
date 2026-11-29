---
brief_id: brief-2026-11-29-windows-ads-execution
event_id: brief-2026-11-29-windows-ads-execution
revision: 1
activity_at: "2026-11-29T02:51:09Z"
title: Windows NTFS Alternate Data Stream Process Execution
slug: 2026-11-windows-ads-execution
description: This detection identifies potential defense evasion where threat actors execute code hidden within NTFS Alternate Data Streams (ADS) using native Windows binaries.
date: "2026-11-29T02:51:09Z"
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
  validation_status: Detection logic mapped from provided Splunk ESCO search criteria.
tags:
  - defense-evasion
  - endpoint
  - windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1564.004
    technique_name: NTFS File Attributes
    evidence: This detection leverages process execution data from sources like Windows process monitoring or Sysmon Event ID 1, focusing on specific processes known for such behavior.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_alternate_datastream___process_execution.yml
  - https://gist.github.com/api0cradle/cdd2d0d0ec9abb686f0e89306e277b8f
  - https://car.mitre.org/analytics/CAR-2020-08-001/
  - https://blogs.juniper.net/en-us/threat-research/bitpaymer-ransomware-hides-behind-windows-alternate-data-streams
  - https://blog.netwrix.com/2022/12/16/alternate_data_stream/
rules:
  - title: Detect Windows Process Execution from Alternate Data Stream
    description: Detects the execution of known Windows binaries from an NTFS Alternate Data Stream, a technique used to hide malicious code from security tools.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1564.004
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy the Sigma detection rule to monitor for process execution patterns indicating NTFS ADS usage.
      owner: Detection Engineering
  hunt_leads:
    - lead: Search for process command lines containing a colon followed by a file extension, indicating a potential ADS stream.
      technique_id: T1564.004
      data_needed:
        - Sysmon Event ID 1
        - Windows Security Event 4688
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: The analytic utilizes regex to identify patterns resembling ADS usage in command lines.
---

## Overview

Threat actors may use NTFS Alternate Data Streams (ADS) to conceal malicious payloads and execute code while bypassing standard file-based security visibility. This detection analytic identifies instances where specific native Windows processes, often abused for file execution, are launched using a file path that references an ADS. 

## Impact

If confirmed, this activity indicates an attacker successfully executing hidden code, potentially facilitating lateral movement, persistence, or further system compromise.

## Recommendation

Detection engineers should ingest process execution logs (Sysmon Event ID 1 or Windows Security Event ID 4688) into their SIEM. Monitor for the specified execution processes (e.g., powershell.exe, rundll32.exe, mshta.exe) when their command line or execution path matches the regular expression for ADS syntax: `(\b)\w+(\.\w+)?:\w+(\.\w{2,4})(?!\.)(\b|\s|&)`.
