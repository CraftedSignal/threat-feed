---
brief_id: brief-2026-12-01-cisco-run-task-persistence
event_id: brief-2026-12-01-cisco-run-task-persistence
revision: 1
activity_at: "2026-12-01T09:25:02Z"
title: 'Cisco Secure Endpoint: Correlated Persistence via Registry Run Keys and Scheduled Tasks'
slug: 2026-12-cisco-run-task-persistence
description: This detection analytic identifies potential adversary persistence by correlating Cisco Secure Endpoint Behavioral Protection events where the same executable is referenced in both a Windows Registry Run key and a scheduled task within a 300-second window.
date: "2026-12-01T09:25:02Z"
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
qa_status:
  verdict: pass
  validation_status: Detection logic defined in source, requires environment integration for Cisco Secure Endpoint alert data.
tags:
  - persistence
  - endpoint
  - cisco-secure-endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547.001
    technique_name: Registry Run Keys / Startup Folder
    evidence: This analytic detects a long Run value and a scheduled-task creation alert referencing the same executable.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1053.005
    technique_name: Scheduled Task
    evidence: This analytic detects a long Run value and a scheduled-task creation alert referencing the same executable.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/cisco_secure_endpoint___run_value_and_task_reference_exe.yml
  - https://docs.amp.cisco.com/en/SecureEndpoint/Secure%20Endpoint%20User%20Guide.pdf
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  hunt_leads:
    - lead: Identify suspicious persistence attempts by searching for Cisco Secure Endpoint Behavioral Protection signatures 20201208164752 (Registry Set) and 20220713143144 (ETW Task Create) on the same host within 300 seconds.
      technique_id: T1547.001
      data_needed:
        - Cisco Secure Endpoint Behavioral Protection Alert Logs
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: This analytic detects a long Run value and a scheduled-task creation alert referencing the same executable.
---

## Overview

This analytic identifies a pattern of persistence where an executable is registered for persistence via both a Windows Registry Run key and a scheduled task. By correlating Cisco Secure Endpoint Behavioral Protection alerts, security teams can identify attempts to establish durable execution. The detection specifically targets events where the Registry Run value is unusually long, followed by the creation of a scheduled task referencing the same file path within a five-minute interval.

## Impact

Adversaries may use overlapping persistence mechanisms to ensure their malicious code survives system reboots and to increase the likelihood of success if one persistence mechanism is identified and remediated.

## Recommendation

Deploy the correlated alert logic to detect combined persistence attempts using Cisco Secure Endpoint telemetry. Review the file signatures, task schedule details, and parent process lineage for all flagged events. Validate if the scheduled task successfully registered or if a behavioral protection action successfully blocked it by reviewing the `bp_data.audit` and `bp_data.details.actions` fields in the alert logs.
