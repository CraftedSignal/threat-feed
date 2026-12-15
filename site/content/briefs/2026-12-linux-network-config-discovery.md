---
brief_id: brief-2026-12-11-linux-network-config-discovery
event_id: brief-2026-12-11-linux-network-config-discovery
revision: 1
activity_at: "2026-12-11T18:32:48Z"
title: 'Elastic: Unusual Linux network configuration discovery'
slug: 2026-12-linux-network-config-discovery
description: This rule utilizes machine learning to identify anomalous execution of network configuration commands on Linux systems that may indicate compromised account activity.
date: "2026-12-11T18:32:48Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Requires environmental machine learning baseline calibration.
tags:
  - discovery
  - linux
  - endpoint
  - machine-learning
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1016
    technique_name: System Network Configuration Discovery
    evidence: Adversaries may exploit these tools to gather network details, aiding in lateral movement or further reconnaissance.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/ml/discovery_ml_linux_system_network_configuration_discovery.toml
  - https://attack.mitre.org/techniques/T1016/
action_plan:
  priority: monitor_or_close
  owners:
    - SOC
    - Detection Engineering
  hunt_leads:
    - lead: Identify users running network discovery commands (ifconfig, ip, netstat, route) outside of expected baseline or administrative windows.
      technique_id: T1016
      data_needed:
        - Auditd process logs
        - Elastic Defend process telemetry
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Focus on commands that are typically used for network discovery, such as ifconfig, ip, netstat, or route.
  mitigation_plan:
    - priority: short_term
      action: Baseline expected administrative and automated network diagnostic activity and add to rule exceptions.
      owner: Detection Engineering
      addresses: False positives
      evidence: Routine administrative tasks by system administrators may trigger the rule.
---

## Overview

This detection rule uses machine learning to identify atypical usage patterns of network configuration commands on Linux systems. By establishing a user behavior baseline, the rule alerts on execution deviations, which may indicate that a compromised account is performing unauthorized network reconnaissance to facilitate lateral movement.

## Impact

Adversaries may exploit legitimate system network configuration tools to gather information about connected networks and hosts. This discovery activity often serves as a precursor to further reconnaissance or lateral movement within an environment.

## Recommendation

- Deploy the anomaly detection machine learning job to establish baseline behavior for user network command activity.
- Review alerts to verify if the commands executed (such as ifconfig, ip, netstat, or route) align with the user's role and responsibilities.
- Investigate account login history and session details for unauthorized access indicators, such as unusual source IPs or abnormal login times.
- Configure exclusions for known administrative accounts, automated maintenance scripts, or network monitoring service accounts to reduce false positives.
