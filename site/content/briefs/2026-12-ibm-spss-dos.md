---
brief_id: brief-2026-12-23-ibm-spss-dos
event_id: brief-2026-12-23-ibm-spss-dos
revision: 1
activity_at: "2026-12-23T12:08:08Z"
title: 'IBM SPSS: Denial of service vulnerability'
slug: 2026-12-ibm-spss-dos
description: IBM SPSS contains a vulnerability that allows a remote, unauthenticated attacker to trigger a denial of service condition.
date: "2026-12-23T12:08:08Z"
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
qa_status:
  verdict: pass
  validation_status: No specific version details provided by source
vendors:
  - IBM
products:
  - SPSS
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5494
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: medium_term
      action: Monitor IBM product security updates and patch once a fix is released.
      evidence: Source identifies a vulnerability in IBM SPSS.
  gaps:
    - Source lacks version specific information required for precise vulnerability management.
---

## Overview

A vulnerability in IBM SPSS allows a remote, unauthenticated attacker to execute a denial of service attack against the affected software. No CVE identifier is provided in the source advisory.

## Recommendation

- Inventory all instances of IBM SPSS within the organization to assess exposure.
- Monitor official IBM security advisories for patches or configuration workarounds.
- Restrict network access to the application to trusted segments until a vendor-supplied update is available.
