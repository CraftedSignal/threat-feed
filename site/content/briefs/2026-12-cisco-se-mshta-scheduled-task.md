---
brief_id: brief-2026-12-01-cisco-se-mshta-scheduled-task
event_id: brief-2026-12-01-cisco-se-mshta-scheduled-task
revision: 1
activity_at: "2026-12-01T09:25:09Z"
title: 'Cisco Secure Endpoint: Correlated detection of scheduled remote MSHTA payload execution'
slug: 2026-12-cisco-se-mshta-scheduled-task
description: This analytic detects potential malicious persistence and execution by correlating Cisco Secure Endpoint Behavioral Protection alerts identifying the registration of a scheduled task referencing a remote HTA URL followed by the execution of that same URL.
date: "2026-12-01T09:25:09Z"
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
  validation_status: Detection logic defined in Splunk SPL; requires environment-specific macro configuration as noted.
tags:
  - persistence
  - execution
  - defense-evasion
  - endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1053
    technique_name: Scheduled Task/Job
    subtechnique_id: T1053.005
    subtechnique_name: Scheduled Task
    evidence: This analytic detects a scheduled-task creation command referencing a remote MSHTA URL and a later MSHTA launch naming that same URL on one endpoint.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1218
    technique_name: System Binary Proxy Execution
    subtechnique_id: T1218.005
    subtechnique_name: Mshta
    evidence: This analytic detects a scheduled-task creation command referencing a remote MSHTA URL and a later MSHTA launch naming that same URL on one endpoint.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/cisco_secure_endpoint___scheduled_remote_mshta_payload_executed.yml
  - https://docs.amp.cisco.com/en/SecureEndpoint/Secure%20Endpoint%20User%20Guide.pdf
  - https://attack.mitre.org/techniques/T1053/005/
  - https://attack.mitre.org/techniques/T1218/005/
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Implement the Cisco Secure Endpoint correlation search in Splunk to identify correlated task creation and HTA execution.
      owner: Detection Engineering
      due: 48h
      evidence: Analytic provided in Splunk ESCU repository.
    - action: Review Cisco Secure Endpoint Behavioral Protection logs for existing evidence of correlated tasks and MSHTA execution.
      owner: SOC
      due: 24h
      evidence: Analytic description indicates high utility in identifying potential persistence.
  hunt_leads:
    - lead: Search for scheduled tasks created within the last 7 days that utilize MSHTA to launch remote URLs.
      technique_id: T1053.005
      data_needed:
        - Cisco Secure Endpoint Threat Detection logs
        - Windows Security Event Logs (Event ID 4698)
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Analytic requires Behavioral Protection alerts but hunt can be extended to broader endpoint telemetry.
  mitigation_plan:
    - priority: medium_term
      action: Restrict the ability of scheduled tasks to execute arbitrary remote content via MSHTA through host-based application control or group policy.
      owner: IT Operations
      addresses: T1053.005
      evidence: Mitigation of persistence via scheduled tasks.
---

## Overview

The detection logic provided by Splunk identifies a post-exploitation pattern where an adversary uses the Windows Task Scheduler (T1053.005) to achieve persistence, pointing to a remote resource, followed by the execution of that resource via MSHTA (T1218.005). By leveraging Cisco Secure Endpoint Behavioral Protection alerts, the analytic correlates the creation of the scheduled task with the subsequent process execution when both events occur within a 5-minute window and share the same remote URL.

## Impact

The observed activity suggests an adversary attempting to maintain persistence and execute remote scripts on a compromised host. Alert correlation provides visibility into the end-to-end chain, though it does not automatically confirm that the task successfully registered or that the remote payload was successfully retrieved and executed by the target system. Analysts should review endpoint logs for task status, process lineage, and any prevention or quarantine actions taken by security controls.

## Recommendation

- Deploy the provided correlation analytic to Splunk environments receiving Cisco Secure Endpoint Behavioral Protection Threat Detection logs.
- Review identified alerts for verification of the task owner, remote URL destination, and business context, as legitimate administrative tools may occasionally use remote scripts.
- In environments where Behavioral Protection is configured to 'Protect' mode, check the bp_data.audit and bp_data.details.actions fields to confirm whether the malicious process was successfully killed or if the attempt persisted.
