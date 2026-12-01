---
brief_id: brief-2026-12-01-potential-on-path-relay
event_id: brief-2026-12-01-potential-on-path-relay
revision: 1
activity_at: "2026-12-01T15:11:42Z"
title: Detecting Adversary-in-the-Middle via On-Path Network Relay
slug: 2026-12-potential-on-path-relay
description: This detection logic identifies potential adversary-in-the-middle attacks where a network TCP flow path is modified via ARP cache poisoning to redirect traffic through an intermediate relay.
date: "2026-12-01T15:11:42Z"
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
  validation_status: Detection logic sourced directly from Elastic production rules.
tags:
  - network-security
  - mitm
  - credential-access
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1557
    technique_name: Adversary-in-the-Middle
    subtechnique_id: T1557.002
    subtechnique_name: ARP Cache Poisoning
    evidence: Identifies an IPv4 TCP connection initially observed between two Ethernet addresses and then observed on two legs through a third MAC address. This path change can follow ARP cache poisoning of a host and its gateway.
    confidence_band: high
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1557
    technique_name: Adversary-in-the-Middle
    subtechnique_id: T1557.002
    subtechnique_name: ARP Cache Poisoning
    evidence: Identifies an IPv4 TCP connection initially observed between two Ethernet addresses and then observed on two legs through a third MAC address. This path change can follow ARP cache poisoning of a host and its gateway.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/network/credential_access_potential_on_path_relay_in_tcp_flow.toml
  - https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf
action_plan:
  priority: elevated
  owners:
    - SOC
    - Network Security
  immediate_actions:
    - action: Deploy ES|QL rule afd05c1d-8e53-4dc5-94c3-fd8ba0b3bf21 to Elastic SIEM.
      owner: Detection Engineering
  hunt_leads:
    - lead: Identify new IP-to-MAC bindings in switch ARP caches and compare against known authorized infrastructure.
      technique_id: T1557.002
      data_needed:
        - Switch ARP tables
        - Network packet captures
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Examine ARP captures, neighbor tables, or switch inspection logs for a new IP-to-MAC binding involving the relay.
---

## Overview

This detection rule identifies TCP connections that abruptly transition from a direct MAC-to-MAC path to a two-leg path through a third, relay MAC address. This topology change is characteristic of ARP cache poisoning, which attackers use to intercept and relay traffic between two legitimate endpoints. The rule relies on monitoring network flow records for changes in Ethernet pathing while maintaining a consistent Community ID.

## Impact

Successful interception allows for credential sniffing, data collection, or unauthorized modification of traffic. If confirmed, the adversary has the capability to observe sensitive information traversing the affected connection.

## Recommendation

- Deploy the provided ES|QL rule within the Elastic Stack (version 9.5.0 or later) to monitor for unexpected path changes.
- Investigate flagged relay MAC addresses in switch forwarding tables to identify the physical port and associated device.
- Audit ARP cache, neighbor tables, and switch inspection logs for unauthorized IP-to-MAC bindings.
- If interception is confirmed, contain the relay device at the switch level, restore legitimate ARP bindings, and initiate a credential rotation for accounts or sessions identified on the compromised path.
