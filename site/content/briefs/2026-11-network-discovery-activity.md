---
brief_id: brief-2026-11-30-network-discovery-activity
event_id: brief-2026-11-30-network-discovery-activity
revision: 1
activity_at: "2026-11-30T17:31:56Z"
title: Endpoint System Network Configuration Discovery Activity
slug: 2026-11-network-discovery-activity
description: This detection logic identifies potential network reconnaissance by monitoring for the rapid, clustered execution of native Windows system discovery utilities.
date: "2026-11-30T17:31:56Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic tested conceptually against described Splunk ES search methodology.
tags:
  - network-discovery
  - reconnaissance
  - endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1016
    technique_name: System Network Configuration Discovery
    evidence: This activity can be significant as it may indicate an attacker attempting to map the network, which is a common precursor to lateral movement or further exploitation.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/potential_system_network_configuration_discovery_activity.yml
rules:
  - title: Detect Clustered Network Discovery Command Execution
    description: Detects the rapid execution (5 or more within 5 minutes) of standard Windows network discovery utilities, which may indicate reconnaissance activity.
    platform: sigma
    severity: medium
    tactics:
      - discovery
    techniques:
      - T1016
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Enable process creation logging to capture command-line arguments for network discovery utilities.
      owner: SOC
      due: 48h
  hunt_leads:
    - lead: Search for multiple distinct network discovery processes initiated by the same parent process within a 5-minute period.
      technique_id: T1016
      data_needed:
        - Process creation events including parent_process_name and process_name.
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: The analytic identifies the rapid execution of processes used for system network configuration discovery on an endpoint.
---

## Overview

The analytic identifies potential unauthorized network configuration discovery by tracking the rapid execution of common Windows system administration tools. The detection monitors for a sequence of 5 or more executions of tools such as ipconfig.exe, net.exe, arp.exe, and others within a 5-minute window. This behavior often serves as a precursor to lateral movement or further exploitation by enabling an attacker to map the network topology.

## Impact

Confirmed malicious activity could provide attackers with insights into the network topology, identification of critical systems, and the ability to plan subsequent attacks, potentially leading to data exfiltration or total system compromise.

## Recommendation

1. Deploy the provided detection logic to monitor endpoint telemetry for clustered discovery commands.
2. Ingest necessary telemetry, specifically process GUID, process name, parent process, and command-line execution data, into your SIEM.
3. Validate the detection against administrative baseline activity to tune out scripts commonly used by IT staff for routine maintenance.
4. Investigate alerts by reviewing the associated parent process and user context to distinguish between legitimate administrative workflows and anomalous discovery behavior.
