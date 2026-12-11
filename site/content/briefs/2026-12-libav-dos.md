---
brief_id: brief-2026-12-10-libav-dos
event_id: brief-2026-12-10-libav-dos
revision: 1
activity_at: "2026-12-10T12:36:53Z"
title: 'Libav: Denial of Service vulnerability'
slug: 2026-12-libav-dos
description: A vulnerability in libav as distributed in Debian Linux allows a remote, unauthenticated attacker to cause a denial-of-service (DoS) condition.
date: "2026-12-10T12:36:53Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass
vendors:
  - Debian
  - Libav
products:
  - Debian Linux
  - libav
affected_os:
  - Debian Linux
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5161
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: short_term
      action: Subscribe to the Debian Security Advisory mailing list and apply updates as they are published.
      evidence: A vulnerability in libav and the Debian operating system allows a remote, unauthenticated attacker to cause a denial-of-service (DoS) condition.
  gaps:
    - No CVE identifier or specific affected version ranges provided in the advisory; monitor for vendor updates.
---

## Overview

The BSI has reported a vulnerability in libav within the Debian Linux operating system. A remote, unauthenticated attacker can exploit this flaw to trigger a denial-of-service (DoS) condition. No specific CVE identifier is currently associated with this notice.

## Impact

The vulnerability allows an unauthenticated, remote attacker to disrupt service availability by triggering a denial-of-service condition.

## Recommendation

- Monitor security bulletins from the Debian security team for the release of patched packages.
- Audit systems using libav and verify that they are up-to-date with the latest security patches provided by the distribution vendor.
