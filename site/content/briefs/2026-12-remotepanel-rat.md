---
brief_id: brief-2026-12-12-remotepanel-rat
event_id: brief-2026-12-12-remotepanel-rat
revision: 1
activity_at: "2026-12-12T00:36:16Z"
title: RemotePanel RAT Execution
slug: 2026-12-remotepanel-rat
description: RemotePanel is a remote access toolkit that provides attackers persistent access to compromised Windows hosts and is often identified alongside the BoundSiphon browser-theft payload.
date: "2026-12-12T00:36:16Z"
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
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1204
    technique_name: User Execution
    subtechnique_id: T1204.002
    subtechnique_name: Malicious File
    evidence: The analytic detects the execution of the RemotePanel RAT, identified by its unique command-line arguments --loveputin and --donbass in process execution telemetry.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_remotepanel_rat_execution.yml
rules:
  - title: Windows RemotePanel RAT Execution
    description: The detection monitors for the execution of the RemotePanel remote access toolkit by searching for processes containing the unique command-line arguments '--loveputin' or '--donbass'.
    platform: sigma
    severity: medium
    tactics:
      - execution
    techniques:
      - T1204.002
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview
RemotePanel is a remote access toolkit that grants attackers persistent access to compromised endpoints. It is reported alongside the BoundSiphon browser-theft payload and can be identified by the presence of the unique command-line arguments '--loveputin' or '--donbass'.

## Attack Chain
The toolkit is identified in endpoint telemetry when a process is executed with the parameters '--loveputin' or '--donbass'.

## Impact
Successful execution of RemotePanel provides attackers with persistent access to compromised Windows hosts.

## Recommendation
Monitor process creation events for the specific command-line arguments '--loveputin' or '--donbass'. Ensure EDR solutions ingest full command-line execution telemetry and maintain process lineage mapping to support this identification.
