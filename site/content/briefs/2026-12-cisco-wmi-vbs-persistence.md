---
brief_id: brief-2026-12-01-cisco-wmi-vbs-persistence
event_id: brief-2026-12-01-cisco-wmi-vbs-persistence
revision: 1
activity_at: "2026-12-01T09:25:38Z"
title: 'Cisco Secure Endpoint: Detection of WMI and Scheduled Task Persistence Patterns'
slug: 2026-12-cisco-wmi-vbs-persistence
description: This analytic identifies potential persistence attempts by correlating WMI-launched VBScript execution with subsequent Windows Scheduled Task creation using the same script path.
date: "2026-12-01T09:25:38Z"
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
  validation_status: Detection logic sourced from verified Splunk ESCU repository
tags:
  - persistence
  - execution
  - windows
  - wmi
  - task-scheduler
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1047
    technique_name: Windows Management Instrumentation
    evidence: This analytic detects a WMI command to start a VBS script followed by a scheduled-task creation command.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1053.005
    technique_name: Scheduled Task
    evidence: This analytic detects a WMI command to start a VBS script followed by a scheduled-task creation command referencing the same script path.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/cisco_secure_endpoint___wmi_script_and_task_command.yml
  - https://docs.amp.cisco.com/en/SecureEndpoint/Secure%20Endpoint%20User%20Guide.pdf
  - https://attack.mitre.org/techniques/T1047/
  - https://attack.mitre.org/techniques/T1053/005/
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Implement the Splunk detection analytic for Cisco Secure Endpoint Behavioral Protection threat detection events.
      owner: Detection Engineering
      due: 48h
      evidence: Analytic provided in Splunk ESCU source.
  hunt_leads:
    - lead: Investigate VBScript execution via WMI followed by Task Scheduler registration within 300 seconds.
      technique_id: T1053.005
      data_needed:
        - Cisco Secure Endpoint Behavioral Protection Threat Detection logs
        - Windows Security Event Logs (4698, 4702)
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The sequence may indicate a persistence attempt by correlating WMI-launched scripts and task creation.
---

## Overview
This detection analytic monitors for a sequence of events reported by Cisco Secure Endpoint Behavioral Protection on a single host: the execution of a VBScript file via WMI, followed by the registration of a scheduled task using the same script path within a 300-second window. The detection is designed to identify potential persistence mechanisms where an adversary uses WMI to initiate a script and then configures it to run periodically via Task Scheduler. 

## Impact
Observed activity may indicate post-exploitation behavior or persistence establishment. However, the detection is an intermediate signal; it does not confirm that the script successfully executed or that the task was registered or persisted. False positives may occur if administrators use WMI to execute and schedule legitimate maintenance scripts.

## Recommendation
- Deploy the provided Splunk analytic to monitor Cisco Secure Endpoint Behavioral Protection logs for the specified signature IDs (20190409192004 and 20200501215232).
- Investigate flagged events by reviewing the contents of the VBScript file, the WMI return status, and the user context of the task creation.
- Utilize the provided drilldown searches in Splunk to verify if the Behavioral Protection response (e.g., kill or quarantine) successfully prevented the activity.
- Manually audit Windows Task Scheduler configurations and WMI event logs on affected endpoints to confirm authorized administrative activity.
