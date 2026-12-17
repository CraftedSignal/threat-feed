---
brief_id: brief-2026-12-16-linux-firewall-disable
event_id: brief-2026-12-16-linux-firewall-disable
revision: 1
activity_at: "2026-12-16T11:42:06Z"
title: 'Linux: Detection of firewall service tampering and defense evasion'
slug: 2026-12-linux-firewall-disable
description: This detection rule identifies suspicious processes on Linux systems that attempt to disable or stop firewall services, such as iptables, nftables, or ufw.
date: "2026-12-16T11:42:06Z"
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
  - defense-evasion
  - impact
  - linux
  - endpoint
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    subtechnique_id: T1562.001
    subtechnique_name: Disable or Modify Tools
    evidence: Adversaries may attempt to disable iptables, nftables, or a firewall service in an attempt to affect how a host is allowed to receive or send network traffic.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    subtechnique_id: T1562.004
    subtechnique_name: Disable or Modify System Firewall
    evidence: The detection rule identifies suspicious processes that attempt to disable or stop firewall services, such as using commands to flush iptables or nftables rules or halt firewall services.
    confidence_band: high
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1489
    technique_name: Service Stop
    evidence: The detection rule identifies suspicious processes that attempt to disable or stop firewall services, such as using commands to flush iptables or nftables rules or halt firewall services.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_attempt_to_disable_iptables_or_firewall.toml
rules:
  - title: Attempt to Disable IPTables or Firewall
    description: Identifies suspicious process executions intended to flush firewall rules, disable firewall utilities, or stop firewall services.
    platform: sigma
    severity: medium
    data_sources:
      - process_creation
      - linux
rules_count: 1
---

## Overview
Adversaries may attempt to disable iptables, nftables, or a firewall service in an attempt to affect how a host is allowed to receive or send network traffic. This detection rule identifies suspicious processes that attempt to disable or stop firewall services, such as using commands to flush iptables or nftables rules or halt firewall services, indicating potential defense evasion tactics.

## Attack Chain
- Defense Evasion (TA0005): Adversaries may impair security tools by disabling or modifying system firewalls (T1562.004) or other system tools (T1562.001).
- Impact (TA0040): Adversaries may stop services (T1489) to interfere with system operations.

## Impact
Disabling a host firewall removes critical security controls, potentially facilitating malicious activities.

## Recommendation
- Review process details (process.name, process.args) and process lineage (process.parent.args) to confirm the intent of commands.
- Investigate the user account associated with the process execution.
- Correlate events with network traffic logs and recent system activity (event.type "start", event.action "exec").
- Isolate the host, terminate suspicious processes, and restore firewall configurations to a known-good state.
