---
brief_id: brief-2026-12-08-chrome-edge-vulnerabilities
event_id: brief-2026-12-08-chrome-edge-vulnerabilities
revision: 1
activity_at: "2026-12-08T15:57:42Z"
title: 'Google Chrome and Microsoft Edge: Multiple vulnerabilities'
slug: 2026-12-chrome-edge-vulnerabilities
description: Multiple unspecified vulnerabilities in Google Chrome and Microsoft Edge may allow attackers to execute arbitrary code, bypass security controls, cause denial-of-service, or manipulate/disclose data.
date: "2026-12-08T15:57:42Z"
type: advisory
types:
  - advisory
severities:
  - high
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
  - Google
  - Microsoft
products:
  - Chrome
  - Edge
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-1130
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Ensure all managed endpoints are configured to automatically update Google Chrome and Microsoft Edge to the latest available versions.
      evidence: Users are advised to update their browsers to the latest versions to mitigate these risks.
---

## Overview

The BSI has reported multiple vulnerabilities affecting Google Chrome and Microsoft Edge. These flaws may enable an attacker to conduct various attacks, including arbitrary code execution, security feature bypass, denial-of-service, or unauthorized data access and manipulation. Specific CVE identifiers and technical exploitation details remain undisclosed in the current advisory. Users are strongly advised to update to the latest versions of these browsers to mitigate potential risks.

## Recommendation

- Update Google Chrome and Microsoft Edge to the latest available versions released by the vendors.
- Monitor browser update deployment status across all managed endpoints to ensure coverage.
