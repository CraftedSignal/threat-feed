---
brief_id: brief-2026-12-21-artex-aof-detections
event_id: brief-2026-12-21-artex-aof-detections
revision: 1
activity_at: "2026-12-21T18:01:10Z"
title: 'ARTEX Agentic Offensive Framework: Emerging Threats detection signatures'
slug: 2026-12-artex-aof-detections
description: Proofpoint has released Suricata network rules for the Emerging Threats set designed to detect activity from the ARTEX agentic offensive framework (AOF), including specific C2 headers, User-Agent strings, and infrastructure communication.
date: "2026-12-21T18:01:10Z"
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
tags:
  - c2
  - reconnaissance
  - network-detection
  - aof
  - ai-security
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1595
    technique_name: Active Scanning
    evidence: These indicators can reveal ARTEX or ARTEX Fork activity, including potential automated API reconnaissance, scanning, or other framework operations.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    subtechnique_id: T1071.001
    subtechnique_name: Web Protocols
    evidence: Five rules monitor inbound HTTP responses for ARTEX-specific indicators, including custom headers... and the cookie identifier artex_gate.
    confidence_band: high
references:
  - https://www.proofpoint.com/us/blog/threat-insight/security-brief-emerging-threats-artex-signatures-available-community
iocs:
  - type: domain
    value: artex.lol
ioc_counts:
  domain: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Network Security
  immediate_actions:
    - action: Update Suricata rulesets to include the latest Emerging Threats definitions targeting ARTEX indicators.
      owner: Network Security
      due: 48h
      evidence: Proofpoint released a dozen Suricata network rules for Emerging Threats.
  hunt_leads:
    - lead: Identify outbound HTTP traffic containing specific User-Agent strings indicative of AOF reconnaissance.
      technique_id: T1595
      data_needed:
        - HTTP proxy or WAF logs
        - Network traffic logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Five rules monitor outbound HTTP requests for distinctive User-Agent strings (scopeweaver, spa-api-recon, mozilla/5.0 (artex), artex, and artexverify/).
---

## Overview

Proofpoint has released a set of twelve Suricata network rules for the Emerging Threats ruleset aimed at detecting activity associated with the ARTEX agentic offensive framework (AOF). AOFs are AI-powered tools designed to automate attack chains including reconnaissance, infrastructure setup, and vulnerability exploitation. These detections are indicator-based and may also identify legitimate penetration testing activity.

## Detection Categories

Proofpoint identified three categories of network activity covered by the new rules:

* Command-and-Control (C2): Rules monitor inbound HTTP responses for indicators including custom headers (x-artex, x-origin-served: artex, x-marker: artex), the string artex in the WWW-Authenticate header, and the cookie identifier artex_gate.
* Framework Usage and Reconnaissance: Rules monitor outbound HTTP requests for specific User-Agent strings such as scopeweaver, spa-api-recon, mozilla/5.0 (artex), artex, and artexverify/.
* Infrastructure Communication: Rules detect DNS queries and outbound TLS connections associated with the domain artex[.]lol and its subdomains.

## Recommendation

* Deploy the updated Emerging Threats (ET) ruleset to network intrusion detection systems to monitor for the identified indicators.
* Prioritize the monitoring of infrastructure communications and internal traffic patterns that match the specified HTTP headers and User-Agent strings.
* Supplement indicator-based detections with behavioral monitoring that focuses on underlying exploitation techniques, as AOFs are designed to be non-deterministic and may evolve to avoid static IOCs.
