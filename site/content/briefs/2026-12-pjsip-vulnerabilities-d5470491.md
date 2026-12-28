---
brief_id: brief-2026-12-28-pjsip-vulnerabilities-d5470491
event_id: brief-2026-12-28-pjsip-vulnerabilities-d5470491
revision: 1
activity_at: "2026-12-28T14:30:46Z"
title: 'PJSIP: Multiple security vulnerabilities'
slug: 2026-12-pjsip-vulnerabilities-d5470491
description: Multiple vulnerabilities in the PJSIP library allow remote, unauthenticated attackers to manipulate data, disclose sensitive information, or trigger a denial of service condition.
date: "2026-12-28T14:30:46Z"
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
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5554
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: medium_term
      action: Inventory software dependencies to identify PJSIP usage in the environment.
      evidence: Source confirms vulnerabilities in PJSIP library.
    - priority: immediate
      action: Subscribe to PJSIP project security advisories to receive notification of patch availability.
      evidence: Source advises of multiple critical vulnerabilities requiring remediation.
---

## Overview
Multiple vulnerabilities have been identified in the PJSIP library. A remote, unauthenticated attacker can exploit these flaws to manipulate or disclose data, or to induce a denial-of-service (DoS) condition. The BSI advisory (WID-SEC-2026-5554) confirms these risks but does not detail specific CVE identifiers or fixed versions at this time. Organizations using PJSIP should monitor for vendor updates and patches.

## Recommendation
- Inventory all applications and services within the environment that utilize the PJSIP library.
- Monitor official PJSIP release channels and the BSI security portal (WID-SEC-2026-5554) for the release of specific CVE identifiers and patch availability.
- Prioritize the implementation of security updates for PJSIP once patches are released by the upstream project or relevant downstream software vendors.
