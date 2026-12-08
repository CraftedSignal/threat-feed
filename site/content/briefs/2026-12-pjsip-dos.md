---
brief_id: brief-2026-12-08-pjsip-dos
event_id: brief-2026-12-08-pjsip-dos
revision: 1
activity_at: "2026-12-08T15:58:03Z"
title: 'PJSIP: Multiple vulnerabilities allow denial of service'
slug: 2026-12-pjsip-dos
description: Multiple vulnerabilities in the PJSIP library allow a remote, anonymous attacker to cause a denial of service condition.
date: "2026-12-08T15:58:03Z"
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
  validation_status: No atomic mapping possible due to lack of specific version or exploit detail.
vendors:
  - PJSIP
products:
  - PJSIP
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5074
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: short_term
      action: Inventory systems utilizing the PJSIP library to prepare for upcoming patches.
      evidence: BSI reports vulnerabilities affecting PJSIP.
  gaps:
    - Missing specific affected and fixed version numbers.
---

## Overview

The German Federal Office for Information Security (BSI) has reported that multiple vulnerabilities exist in the PJSIP library. These flaws can be leveraged by a remote, unauthenticated attacker to trigger a denial of service (DoS) state.

## Impact

Successful exploitation of these vulnerabilities results in a denial of service condition, disrupting the availability of the affected PJSIP-based services.

## Recommendation

- Monitor the PJSIP project for security updates or patched versions.
- Inventory all applications and services that utilize the PJSIP library.
- Implement network-level filtering or rate-limiting for SIP traffic to mitigate potential exploitation attempts until patches are applied.
