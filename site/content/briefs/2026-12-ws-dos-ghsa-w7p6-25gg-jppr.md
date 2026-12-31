---
brief_id: brief-2026-12-31-ws-dos-ghsa-w7p6-25gg-jppr
event_id: brief-2026-12-31-ws-dos-ghsa-w7p6-25gg-jppr
revision: 1
activity_at: "2026-12-31T18:37:58Z"
title: 'ws: Denial of service via uncaught TypeError (CVE-2026-162252)'
slug: 2026-12-ws-dos-ghsa-w7p6-25gg-jppr
description: The 'ws' WebSocket library contains a vulnerability that allows a remote peer to trigger an uncaught TypeError and crash the process via specially timed WebSocket frames.
date: "2026-12-31T18:37:58Z"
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
has_poc: true
products:
  - ws
product_versions:
  - product: ws
    range: '>= 5.0.0, < 5.2.9'
  - product: ws
    range: '>= 6.0.0, < 6.2.8'
  - product: ws
    range: '>= 7.0.0, < 7.5.15'
  - product: ws
    range: '>= 8.0.0, < 8.23.2'
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: The resulting exception can crash the peer's process and cause a denial of service.
    confidence_band: high
cves:
  - id: CVE-2026-162252
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-w7p6-25gg-jppr
  - https://cveawg.mitre.org/api/cve/CVE-2026-162252
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Search for sudden process terminations of Node.js services utilizing the 'ws' library, specifically looking for instances where the application exits immediately following the receipt of WebSocket upgrade requests containing 'permessage-deflate' headers.
      technique_id: T1499
      data_needed:
        - Process exit logs
        - Application error/stderr logs
        - Network flow logs for WebSocket upgrade handshake
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The resulting exception can crash the peer's process and cause a denial of service.
  mitigation_plan:
    - priority: immediate
      action: Upgrade 'ws' to the fixed versions 5.2.9, 6.2.8, 7.5.15, or 8.23.2.
      evidence: The vulnerability was fixed in ws@8.23.2 and backported to ws@7.5.15, ws@6.2.8, and ws@5.2.9.
    - priority: short_term
      action: Disable the 'permessage-deflate' extension for versions outside the 8.17.0 to 8.23.1 range.
      evidence: In vulnerable versions outside the 8.17.0 to 8.23.2 range, the issue can be prevented by disabling the permessage-deflate extension.
---

## Overview
A vulnerability exists in the 'ws' WebSocket library for Node.js, where specifically timed WebSocket frames can trigger an uncaught TypeError. This exception leads to a process crash, resulting in a denial of service. The issue is linked to the processing of the 'permessage-deflate' extension. The vulnerability affects multiple release branches of 'ws', and while disabling 'permessage-deflate' serves as a workaround for many versions, it is ineffective in the 8.17.0 through 8.23.1 release range. This issue is identified as CVE-2026-162252.

## Impact
A remote, unauthenticated peer can cause a service interruption by sending a series of malformed WebSocket frames that crash the Node.js process. This can impact any application using vulnerable versions of the 'ws' library, particularly if the 'permessage-deflate' extension is enabled.

## Recommendation
- Upgrade 'ws' to the following fixed versions to remediate the vulnerability:
 - Upgrade to 5.2.9 for the 5.x branch.
 - Upgrade to 6.2.8 for the 6.x branch.
 - Upgrade to 7.5.15 for the 7.x branch.
 - Upgrade to 8.23.2 for the 8.x branch.
- If immediate patching is not possible for versions outside the 8.17.0-8.23.1 range, disable the 'permessage-deflate' extension as a temporary mitigation measure.
