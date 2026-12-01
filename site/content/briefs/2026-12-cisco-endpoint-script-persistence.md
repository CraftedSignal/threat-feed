---
brief_id: brief-2026-12-01-cisco-endpoint-script-persistence
event_id: brief-2026-12-01-cisco-endpoint-script-persistence
revision: 1
activity_at: "2026-12-01T09:23:27Z"
title: 'Cisco Secure Endpoint: Detection of Staged Script Persistence'
slug: 2026-12-cisco-endpoint-script-persistence
description: This detection analytic identifies potential post-exploitation persistence by correlating Cisco Secure Endpoint Behavioral Protection alerts for script downloads followed by scheduled task registration.
date: "2026-12-01T09:23:27Z"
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
  validation_status: Detection logic is defined via Splunk search syntax; environment validation required.
tags:
  - persistence
  - command-and-control
  - endpoint
  - behavioral-protection
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1053
    technique_name: Scheduled Task/Job
    subtechnique_id: T1053.005
    subtechnique_name: Scheduled Task
    evidence: This analytic detects a PowerShell download alert followed by a scheduled-task creation command naming the same script, by correlating Cisco Secure Endpoint Behavioral Protection alerts.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: This analytic detects a PowerShell download alert followed by a scheduled-task creation command naming the same script.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/cisco_secure_endpoint___downloaded_script_in_task_command.yml
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  hunt_leads:
    - lead: Identify hosts where both a file download and a subsequent scheduled task creation involving a .ps1 file occurred within 5 minutes.
      technique_id: T1053.005
      data_needed:
        - Cisco Secure Endpoint Behavioral Protection Threat Detection logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: This analytic detects a PowerShell download alert followed by a scheduled-task creation command naming the same script, by correlating Cisco Secure Endpoint Behavioral Protection alerts.
---

## Overview

The Cisco Secure Endpoint - Downloaded Script in Task Command analytic correlates two distinct Behavioral Protection alerts to identify potential persistence mechanisms on Windows hosts. The detection triggers when a script file download (signature ID 20200719101800) is followed by a scheduled task creation command referencing that same file path (signature ID 20220408163700) within a 5-minute window.

## Attack Chain

1. **Download:** A script is transferred to the endpoint, triggering a Behavioral Protection download alert.
2. **Staging:** The script is placed in a filesystem location accessible for execution.
3. **Persistence Registration:** An adversary executes a command to register the script as a scheduled task to ensure continued execution.

## Impact

Successful execution of this sequence facilitates persistent access to the compromised host. However, detection alerts do not confirm the success of either the download or the task registration; security teams must audit the specific task XML and endpoint telemetry to confirm the actual outcome.

## Recommendation

- Deploy the analytic to identify correlated download and scheduling behavior on Windows endpoints.
- Utilize the provided drilldown searches to pivot into Cisco Secure Endpoint Behavioral Protection logs and Cloud IOC data for context on the flagged events.
- Review the download URL, script content, the user account involved, and the parent process responsible for the task creation to determine the intent and legitimacy of the activity.
- Verify the status of Behavioral Protection actions (e.g., kill or quarantine) before initiating full incident response, as these actions might have already blocked the malicious sequence.
