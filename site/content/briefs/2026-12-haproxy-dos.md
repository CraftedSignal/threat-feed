---
brief_id: brief-2026-12-18-haproxy-dos
event_id: brief-2026-12-18-haproxy-dos
revision: 1
activity_at: "2026-12-18T14:43:30Z"
title: 'HAProxy: Multiple denial of service vulnerabilities'
slug: 2026-12-haproxy-dos
description: Multiple denial-of-service vulnerabilities in HAProxy allow remote, anonymous attackers to impact service availability.
date: "2026-12-18T14:43:30Z"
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
vendors:
  - HAProxy
products:
  - HAProxy
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in HAProxy ausnutzen, um einen Denial of Service Angriff durchzuführen.
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5409
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify anomalous spikes in HAProxy process crashes or sudden restarts that coincide with incoming traffic surges or malformed request patterns.
      technique_id: T1499
      data_needed:
        - HAProxy process logs
        - System authentication/service logs
        - Network traffic flow logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in HAProxy ausnutzen, um einen Denial of Service Angriff durchzuführen.
  mitigation_plan:
    - priority: short_term
      action: Inventory all internet-facing and internal HAProxy instances to prepare for rapid patching.
      evidence: The advisory indicates vulnerabilities exist in HAProxy; inventorying assets is necessary for remediation.
  gaps:
    - Specific version numbers and CVE identifiers are not yet available.
---

## Overview

The German Federal Office for Information Security (BSI) has reported that multiple vulnerabilities exist in HAProxy that can be exploited by a remote, anonymous attacker to trigger a denial of service (DoS) condition. Specific CVE identifiers and affected version ranges have not been publicly disclosed at this time.

## Impact

Successful exploitation of these vulnerabilities results in a denial of service, rendering the affected HAProxy instance unavailable to legitimate users.

## Recommendation

- Inventory all deployments of HAProxy within your environment.
- Monitor the official HAProxy security advisory channels for the publication of specific vulnerability details, affected versions, and security patches.
- Prioritize the application of vendor-provided updates as soon as they are released to remediate the vulnerable software.
