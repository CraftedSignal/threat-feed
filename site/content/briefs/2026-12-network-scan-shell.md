---
brief_id: brief-2026-12-11-network-scan-shell
event_id: brief-2026-12-11-network-scan-shell
revision: 1
activity_at: "2026-12-11T12:31:27Z"
title: 'Linux/macOS: Potential network discovery via shell built-in networking'
slug: 2026-12-network-scan-shell
description: This detection rule identifies potential network scanning activity where a parent shell process initiates connections to at least five distinct destination addresses or ports within a nine-minute window using shell built-in features.
date: "2026-12-11T12:31:27Z"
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
tags:
  - discovery
  - linux
  - macos
  - endpoint-detection
affected_os:
  - Linux
  - macOS
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1046
    technique_name: Network Service Discovery
    evidence: Adversaries can repeatedly invoke these features to identify reachable hosts or exposed services without using a dedicated scanning utility.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/discovery_shell_network_scan_by_parent.toml
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Configure Elastic Defend to monitor process events and ingest into the SIEM to enable detection of these shell-based scan patterns.
      owner: Detection Engineering
      due: 48h
      evidence: This rule requires process events from Elastic Defend on Linux or macOS.
  hunt_leads:
    - lead: Search for shell command-line executions containing references to /dev/tcp/, /dev/udp/, or ztcp to identify manual or automated scanning attempts.
      technique_id: T1046
      data_needed:
        - Process creation events (Image, CommandLine, ParentProcess)
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Bash and compatible shells can open connections by redirecting input or output to /dev/tcp/host/port or /dev/udp/host/port.
  gaps:
    - Scan loops contained entirely within a single shell script where variables remain unresolved in the command_line are not visible to this rule.
---

## Overview

Bash and compatible shells can perform network interactions by redirecting input or output to pseudo-devices such as /dev/tcp or /dev/udp. Similarly, the Zsh TCP networking module provides functionality via zsh/net/tcp and ztcp. Threat actors can abuse these features to identify reachable hosts or open ports without the need for dedicated scanning utilities.

This detection logic, provided by Elastic, aggregates process command-line arguments to count unique destination addresses and ports targeted by a single parent process. The rule triggers when a shell process initiates connections to five or more distinct destination addresses or ports within a nine-minute lookback period.

## Impact

Adversaries can perform horizontal host discovery or vertical port scanning to map internal infrastructure, identify exposed services, and plan subsequent lateral movement or exploitation, all while remaining under the radar of traditional network security monitoring tools that look for common scanning binary signatures.

## Recommendation

- Deploy the provided Elastic detection logic to monitor for shell-based networking patterns.
- Investigate parent processes that trigger these alerts, focusing on ancestry, command-line arguments, and the user context.
- Establish baselines for administrative or automated deployment scripts that may legitimately use these shell features for connectivity health checks.
- Correlate flagged shell activity with downstream network connection logs to determine if unauthorized access or follow-on exploitation occurred.
