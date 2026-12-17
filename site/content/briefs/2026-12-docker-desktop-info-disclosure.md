---
brief_id: brief-2026-12-17-docker-desktop-info-disclosure
event_id: brief-2026-12-17-docker-desktop-info-disclosure
revision: 1
activity_at: "2026-12-17T15:38:40Z"
title: 'Docker Desktop: Local information disclosure vulnerability'
slug: 2026-12-docker-desktop-info-disclosure
description: A local vulnerability in Docker Desktop allows an attacker to disclose or manipulate sensitive information.
date: "2026-12-17T15:38:40Z"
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
  - Docker
products:
  - Docker Desktop
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5363
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: medium_term
      action: Monitor vendor advisories for patch availability and update Docker Desktop upon release.
      evidence: Source indicates a vulnerability without a currently identified patch.
  gaps:
    - Lack of specific version data prevents targeted patching or inventory scanning.
---

## Overview

According to BSI, a vulnerability exists in Docker Desktop that can be exploited by a local attacker. Successful exploitation allows for the disclosure or manipulation of information. No CVE identifier or specific affected version information is provided in the source report.

## Recommendation

- Monitor official Docker security advisories for the release of a patch addressing this information disclosure vulnerability.
- Restrict access to systems running Docker Desktop to authorized users only, as the vulnerability requires local access for exploitation.
