---
brief_id: brief-2026-12-16-pjsip-vulnerabilities
event_id: brief-2026-12-16-pjsip-vulnerabilities
revision: 2
activity_at: "2026-12-17T15:45:14Z"
revision_history:
  - revision: 2
    at: "2026-12-17T15:45:14Z"
    checksum: sha256:7b28774c0c0d9350c3708d85073647daa6b7c9a326d4bbf6d551f3e68e01239a
    summary: added coverage for PJSIP
    changed_fields:
      - action_plan
      - lastmod
      - references
      - ttps
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5372
title: 'PJSIP: Denial of service and security bypass vulnerabilities'
slug: 2026-12-pjsip-vulnerabilities
description: PJSIP contains multiple vulnerabilities that can be exploited by a remote, unauthenticated attacker to cause a denial-of-service condition or to bypass security measures.
date: "2026-12-16T17:56:08Z"
lastmod: "2026-12-17T15:44:24Z"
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
  - PJSIP
products:
  - PJSIP
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in PJSIP ausnutzen, um einen Denial of Service Angriff durchzuführen oder Sicherheitsmaßnahmen zu umgehen.
    confidence_band: high
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Ein entfernter Angreifer kann mehrere Schwachstellen in PJSIP ausnutzen, um einen Denial of Service Angriff durchzuführen.
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5341
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5372
action_plan:
  priority: elevated
  immediate_actions:
    - action: Inventory all services utilizing PJSIP to facilitate patching once fixes are released.
      owner: Vulnerability Management Team
  hunt_leads:
    - lead: Monitor network traffic for unusual or malformed SIP packets targeting PJSIP endpoints, which may indicate exploitation attempts.
      data_needed:
        - Network traffic logs (SIP/UDP/TCP)
        - Application logs for PJSIP-based services
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in PJSIP ausnutzen.
    - lead: Monitor for anomalous SIP traffic volume or malformed SIP packets that may correlate with service instability in PJSIP-based applications.
      technique_id: T1499
      priority: medium
      confidence: medium
      disposition: close_gap_first
      evidence: Ein entfernter Angreifer kann mehrere Schwachstellen in PJSIP ausnutzen, um einen Denial of Service Angriff durchzuführen.
updates:
  - at: "2026-12-17T15:44:24Z"
    level: L1
    summary: added coverage for PJSIP
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5372
---

## Overview

Multiple vulnerabilities have been identified in PJSIP. A remote, unauthenticated attacker can exploit these flaws to trigger a denial of service (DoS) or bypass security measures implemented within the library.

## Impact

Successful exploitation allows an unauthenticated, remote attacker to degrade service availability or compromise the security integrity of the affected PJSIP-based applications.

## Recommendation

- Monitor the BSI or official PJSIP security channels for the release of fixed versions.
- Inventory all applications in the environment that utilize PJSIP to prepare for patching.
- If possible, restrict access to PJSIP-based services to trusted IP ranges until updates are applied.
