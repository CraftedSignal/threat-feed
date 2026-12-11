---
brief_id: brief-2026-12-07-openshell-denied-connection-burst
event_id: brief-2026-12-07-openshell-denied-connection-burst
revision: 1
activity_at: "2026-12-07T21:36:13Z"
title: NVIDIA OpenShell Sandbox Denied Connection Burst
slug: 2026-12-openshell-denied-connection-burst
description: This rule identifies potential network reconnaissance within NVIDIA OpenShell sandboxes by detecting bursts of policy-denied outbound connections to distinct hostnames.
date: "2026-12-07T21:36:13Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
tags:
  - Container
  - GenAI
  - OpenShell
  - Threat Detection
  - Discovery
vendors:
  - NVIDIA
products:
  - NVIDIA OpenShell (requires Elastic Stack 9.4.0 or later)
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1046
    technique_name: Network Service Discovery
    evidence: A sandboxed agent that repeatedly hits the network policy across a wide set of hosts is enumerating what it is allowed to reach.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/openshell/discovery_openshell_denied_connection_burst.toml
  - https://docs.nvidia.com/openshell/observability/logging
  - https://docs.nvidia.com/openshell/observability/ocsf-json-export
  - https://www.elastic.co/docs/reference/integrations/openshell
action_plan:
  hunt_leads:
    - lead: Identify sandbox containers exhibiting egress discovery behavior by grouping OCSF network activity events where event.action is 'denied'. Specifically, look for instances where a single container.id attempts to connect to a high volume of unique destination.domain values (10 or more) and records at least 25 total denied connection attempts within a 5-minute window, indicating active policy probing.
      technique_id: T1046
      data_needed:
        - logs-openshell.ocsf-*
        - container.id
        - container.name
        - destination.domain
        - event.action
        - event.category
        - event.code
        - network.direction
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A sandboxed agent that repeatedly hits the network policy across a wide set of hosts is enumerating what it is allowed to reach, either because it is scanning for an exfiltration or command-and-control path.
---

## Overview

The Elastic detection rule for NVIDIA OpenShell identifies a burst of policy-denied outbound connections from a single OpenShell sandbox to multiple distinct destination hostnames within a short window. This activity suggests that an agent is enumerating allowed network paths, which may precede exfiltration or command-and-control communication.

## Attack Chain

An agent inside an OpenShell sandbox attempts to connect to multiple distinct destinations. If these requests are blocked by the sandbox network policy, the OpenShell Sandbox Supervisor generates audit events. This rule triggers when at least 25 denied connections to at least 10 distinct hostnames are observed for a single `container.id` within the 5-minute rule window.

## Impact

Adversaries may probe sandbox network boundaries to identify reachable egress paths for data theft or remote control. Normal agent workloads typically retry the same host rather than fanning out across multiple distinct hostnames.

## Recommendation

- Implement the rule using Elastic Stack 9.4.0 or later.
- Enable OCSF logging in the OpenShell configuration to populate the required audit events.
- Investigate alerts by reviewing the distinct destination domains and IPs, checking sandbox owner tasks, and looking for associated allowed connections in the same time window to identify the agent's intent.
