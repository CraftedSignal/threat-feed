---
brief_id: brief-2026-12-07-openshell-egress-detection
event_id: brief-2026-12-07-openshell-egress-detection
revision: 1
activity_at: "2026-12-07T21:35:47Z"
title: 'NVIDIA OpenShell: Unusual binary egress detection'
slug: 2026-12-openshell-egress-detection
description: NVIDIA OpenShell sandbox activity monitoring identifies potential command and control by alerting on the first occurrence of an executable making an allowed outbound network connection.
date: "2026-12-07T21:35:47Z"
lastmod: "2026-12-07T21:36:31Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
tags:
  - 'Domain: Container'
  - 'Domain: GenAI'
  - 'Data Source: OpenShell'
  - 'Use Case: Threat Detection'
  - 'Tactic: Command and Control'
vendors:
  - NVIDIA
products:
  - OpenShell
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: Identifies an executable making its first allowed outbound network connection across monitored OpenShell sandboxes within a 14-day history window.
    confidence_band: high
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1046
    technique_name: Network Service Discovery
    evidence: An agent reaching for internal addresses is most often probing the host network, looking for the container runtime socket, the gateway, or other workloads.
  - tactic_id: TA0008
    tactic_name: Lateral Movement
    technique_id: T1021
    technique_name: Remote Services
    evidence: an agent... attempting to move laterally after being compromised through prompt injection.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/openshell/command_and_control_openshell_allowed_egress_unusual_binary.toml
  - https://docs.nvidia.com/openshell/observability/logging
  - https://docs.nvidia.com/openshell/observability/ocsf-json-export
  - https://www.elastic.co/docs/reference/integrations/openshell
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/openshell/command_and_control_openshell_http_authority_mismatch.toml
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/openshell/command_and_control_openshell_ip_literal_or_nonweb_port_egress.toml
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/openshell/command_and_control_openshell_unauthorized_binary_egress.toml
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/openshell/discovery_openshell_sandbox_private_network_connection.toml
action_plan:
  hunt_leads:
    - lead: Identify newly observed binaries performing allowed outbound network connections within OpenShell sandboxes by comparing current process.executable values against a 14-day baseline to surface potential unauthorized tools or malicious agents.
      technique_id: T1105
      data_needed:
        - logs-openshell.ocsf-*
        - process.executable
        - network.direction
        - event.action
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Identifies an executable making its first allowed outbound network connection across monitored OpenShell sandboxes within a 14-day history window.
updates:
  - at: "2026-12-07T21:36:31Z"
    level: L1
    summary: added coverage for OpenShell
    sources:
      - elastic
    source_urls:
      - https://github.com/elastic/detection-rules/blob/main/rules/integrations/openshell/discovery_openshell_sandbox_private_network_connection.toml
---

## Overview

This detection rule monitors NVIDIA OpenShell sandbox environments for potential unauthorized command and control (C2) activity. It baselines process executables over a 14-day window and triggers an alert when a previously unseen binary successfully initiates an allowed outbound network connection. Such activity may indicate the introduction of malicious tools, unauthorized use of interpreters, or prompt-injected agents communicating through established policy apertures.

## Impact

Successful identification of new binaries making outbound connections allows security teams to identify potential policy scope drift, unauthorized tool execution, or malicious agent activity.

## Recommendation

- Deploy the Elastic OpenShell integration, which requires Elastic Stack 9.4.0 or later.
- Ensure OCSF-formatted logs from the OpenShell Sandbox Supervisor are ingested.
- Audit existing OpenShell sandbox policies to ensure binary and destination authorizations are scoped to the minimum necessary requirements.
- Use the provided investigation fields to validate the origin of unexpected binaries, reviewing command-line arguments and parent processes to differentiate between legitimate updates and malicious activity.
