---
brief_id: brief-2026-11-30-vllm-dos
event_id: brief-2026-11-30-vllm-dos
revision: 1
activity_at: "2026-11-30T18:33:29Z"
title: 'vLLM: Denial of Service vulnerabilities'
slug: 2026-11-vllm-dos
description: The vLLM framework is affected by multiple vulnerabilities that allow remote, unauthenticated attackers to perform Denial of Service attacks.
date: "2026-11-30T18:33:29Z"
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
  - vLLM
products:
  - vLLM
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in vllm ausnutzen, um einen Denial of Service Angriff durchzuführen.
    confidence_band: high
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4861
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Inventory all public-facing vLLM deployments and restrict access to trusted networks.
      owner: IT Operations
      due: 48h
      evidence: Advisory confirms remote unauthenticated exploitability.
  hunt_leads:
    - lead: Monitor for anomalous high-frequency requests or malformed payloads targeting the vLLM API endpoint that trigger service crashes or high CPU/memory usage.
      technique_id: T1498
      data_needed:
        - Application logs
        - Service metrics
        - Network traffic logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Remote DoS vulnerability requires monitoring incoming request patterns for exploit attempts.
---

## Overview

According to the BSI security advisory WID-SEC-2026-4861, the vLLM framework contains multiple vulnerabilities that enable a Denial of Service (DoS) condition. A remote, unauthenticated attacker can exploit these flaws to disrupt the availability of the affected service. No further technical details regarding the specific vulnerability vectors or affected versions were disclosed at the time of this publication.

## Impact

Successful exploitation results in a Denial of Service, rendering the vLLM service unavailable to users.

## Recommendation

Monitor official vLLM project communications for specific patch announcements and security advisories. Ensure that instances of vLLM are not exposed to untrusted networks until updates are applied.
