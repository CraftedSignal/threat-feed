---
brief_id: brief-2026-12-01-cisco-endpoint-registry-rclone
event_id: brief-2026-12-01-cisco-endpoint-registry-rclone
revision: 1
activity_at: "2026-12-01T09:24:46Z"
title: 'Cisco Secure Endpoint: Registry Hive Export and Rclone Transfer Detection'
slug: 2026-12-cisco-endpoint-registry-rclone
description: This analytic detects potential credential collection and exfiltration by correlating Windows registry hive exports with subsequent rclone transfer activity using Cisco Secure Endpoint Behavioral Protection logs.
date: "2026-12-01T09:24:46Z"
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
  validation_status: Detection logic reviewed against Splunk ESCU source.
tags:
  - cisco-secure-endpoint
  - rclone
  - credential-access
  - data-exfiltration
mitre_ttps:
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1012
    technique_name: Query Registry
    evidence: This analytic detects a Windows registry hive export alert followed by an rclone copy command naming the exact exported file.
    confidence_band: high
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1048
    technique_name: Exfiltration Over Alternative Protocol
    evidence: This analytic detects a Windows registry hive export alert followed by an rclone copy command naming the exact exported file.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/cisco_secure_endpoint___registry_hive_export_and_rclone_transfer.yml
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy and tune the Cisco Secure Endpoint Registry Hive Export and Rclone Transfer correlation search in Splunk.
      owner: Detection Engineering
      due: 48h
      evidence: Splunk ESCU analytic documentation.
  hunt_leads:
    - lead: Identify rclone executions that reference common registry hive extensions (e.g., .hiv, .dat, .sys) or paths.
      technique_id: T1048
      data_needed:
        - Cisco Secure Endpoint Behavioral Protection logs
        - Endpoint Process Creation logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries use rclone to transfer sensitive files identified in registry hive exports.
---

## Overview

The Splunk ES Content Update (ESCU) team has released an analytic designed to identify suspicious patterns where Windows registry hives are exported and then moved using the rclone command-line tool. Threat actors often export registry hives such as SAM, SECURITY, or SYSTEM to facilitate offline credential cracking. By correlating these distinct actions - a registry export followed by an rclone copy command involving the exported file - security teams can identify potential exfiltration attempts.

## Impact

This behavior is indicative of post-exploitation activity focused on credential theft and data exfiltration. While the detection flags the activity, the presence of an rclone command does not confirm that data transfer successfully completed or that the registry hive was successfully exfiltrated. Defenders should verify the specific hive involved and check if the file was quarantined by Cisco Secure Endpoint's Behavioral Protection (BP) engine in Protect mode.

## Recommendation

- Deploy the provided correlation analytic in Splunk using Cisco Secure Endpoint Behavioral Protection Threat Detection logs.
- Investigate flagged events by reviewing the registry hive, the destination of the rclone transfer, and the involved user account.
- For any positive alert, consult the Cisco Secure Endpoint console to check the audit and action details, confirming whether the BP engine successfully prevented the process or quarantined the file.
- Establish baselines for authorized backup and migration tools in the environment to reduce false positives associated with registry hive handling.
