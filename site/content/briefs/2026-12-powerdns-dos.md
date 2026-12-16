---
brief_id: brief-2026-12-16-powerdns-dos
event_id: brief-2026-12-16-powerdns-dos
revision: 1
activity_at: "2026-12-16T22:08:36Z"
title: 'PowerDNS: Multiple Denial of Service vulnerabilities'
slug: 2026-12-powerdns-dos
description: PowerDNS is vulnerable to multiple remote, anonymous Denial of Service (DoS) attacks that impact service availability.
date: "2026-12-16T22:08:36Z"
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
  validation_status: no_atomic_mapping
vendors:
  - PowerDNS
products:
  - PowerDNS
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in PowerDNS ausnutzen, um einen Denial of Service Angriff durchzuführen.
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2025-2758
action_plan:
  priority: elevated
  immediate_actions:
    - action: Inventory all PowerDNS instances within the network environment.
      owner: Infrastructure Team
    - action: Subscribe to official PowerDNS security announcements for patch notifications.
      owner: Security Operations
  hunt_leads:
    - lead: Monitor DNS service logs for abnormal volumes of malformed or unexpected request types that may indicate DoS exploitation attempts.
      technique_id: T1498
      data_needed:
        - DNS server application logs
        - Traffic flow logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in PowerDNS ausnutzen, um einen Denial of Service Angriff durchzuführen.
---

## Overview

PowerDNS contains multiple vulnerabilities that can be exploited by an unauthenticated remote attacker to perform a Denial of Service (DoS) attack. These vulnerabilities allow attackers to disrupt the availability of the PowerDNS service.

## Impact

Successful exploitation of these vulnerabilities leads to a Denial of Service, rendering the PowerDNS service unavailable for legitimate queries.

## Recommendation

1. Review the official PowerDNS security portal for updated software versions and patch availability.
2. Monitor DNS infrastructure for unusual spikes in error rates or service restarts that may indicate DoS attempts.
3. Ensure DNS servers are not exposed to untrusted networks unnecessarily to minimize the attack surface for remote exploitation.
