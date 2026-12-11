---
brief_id: brief-2026-12-11-jasper-info-disclosure
event_id: brief-2026-12-11-jasper-info-disclosure
revision: 1
activity_at: "2026-12-11T13:06:37Z"
title: 'JasPer: Information disclosure vulnerability'
slug: 2026-12-jasper-info-disclosure
description: A remote, unauthenticated attacker can exploit a vulnerability in the JasPer library to perform information disclosure.
date: "2026-12-11T13:06:37Z"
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
qa_status:
  verdict: pass
vendors:
  - JasPer
products:
  - JasPer
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5207
action_plan:
  priority: enrich_before_decision
  immediate_actions:
    - action: Inventory applications utilizing the JasPer library
      evidence: The source identifies JasPer as the affected component.
  enrichment_needed:
    - item: CVE identifier and affected version range
      reason: The source advisory lacks the specific vulnerability identifier and affected version scope, which are required for targeted patching.
      evidence: The advisory at the provided URL does not contain CVE metadata or versioning information.
---

## Overview

The BSI has issued a security advisory regarding a vulnerability in the JasPer library. The vulnerability allows a remote, anonymous attacker to disclose sensitive information. No specific CVE identifier or technical details regarding the root cause or exploitation path were provided in the advisory.

## Recommendation

- Inventory all applications in the environment that utilize the JasPer library.
- Monitor vendor security bulletins and the official JasPer repository for the release of security patches or updated versions.
