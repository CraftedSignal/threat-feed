---
brief_id: brief-2026-12-31-ws-dos-ghsa-25qv-j4h4-x525
event_id: brief-2026-12-31-ws-dos-ghsa-25qv-j4h4-x525
revision: 1
activity_at: "2026-12-31T18:37:50Z"
title: 'ws: Denial of service via event loop blocking (CVE-2026-162251)'
slug: 2026-12-ws-dos-ghsa-25qv-j4h4-x525
description: The ws WebSocket library is vulnerable to a denial-of-service condition due to quadratic time complexity in the processing of buffered chunks, where an attacker can trigger event loop blocking by sending a large number of small chunks.
date: "2026-12-31T18:37:50Z"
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
cpes:
  - cpe:2.3:a:ws:ws:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - ws
products:
  - ws
product_versions:
  - product: ws
    range: '>= 2.0.0, < 5.2.10'
  - product: ws
    range: '>= 6.0.0, < 6.2.9'
  - product: ws
    range: '>= 7.0.0, < 7.5.16'
  - product: ws
    range: '>= 8.0.0, < 8.23.4'
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Stalling the event loop is a denial of service.
cves:
  - id: CVE-2026-162251
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-25qv-j4h4-x525
  - https://cveawg.mitre.org/api/cve/CVE-2026-162251
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify Node.js applications experiencing anomalous event loop latency or recurring service restarts following periods of high frequency, low-payload WebSocket connection activity.
      technique_id: T1499
      data_needed:
        - application_performance_logs
        - service_health_metrics
        - web_server_access_logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Stalling the event loop is a denial of service.
  mitigation_plan:
    - priority: immediate
      action: Upgrade ws to versions 5.2.10, 6.2.9, 7.5.16, or 8.23.4 depending on the currently deployed major version.
      evidence: The vulnerability was fixed in ws@8.23.4 and backported to ws@7.5.16, ws@6.2.9, and ws@5.2.10.
  gaps:
    - No reliable network-level detection signature exists for the specific frame-processing logic flaw.
---

## Overview

The ws WebSocket library for Node.js is vulnerable to a denial-of-service (DoS) condition when parsing WebSocket frames (CVE-2026-162251). The issue arises due to quadratic time complexity in the frame receiver logic when removing chunks from an internal queue using Array.prototype.shift(). An attacker can exploit this by sending a high volume of tiny buffered chunks, which forces the event loop to spend excessive time on queue management. This attack is significantly more practical over TLS because TLS records are surfaced as individual chunks to the application layer, facilitating the delivery of many small payloads. The event loop can be blocked for multiple seconds, causing a denial of service.

## Impact

The vulnerability allows a remote attacker to trigger a denial-of-service condition by blocking the Node.js event loop of a target server. This impact is observed in both TLS-encrypted and plain TCP connections, though TLS makes the attack vector more reliable and efficient.

## Recommendation

- Upgrade to the following fixed versions to address CVE-2026-162251:
 - ws 5.2.10 or later
 - ws 6.2.9 or later
 - ws 7.5.16 or later
 - ws 8.23.4 or later
- If immediate patching is not possible, mitigate the impact by lowering the value of the `maxBufferedChunks` configuration option in the affected ws version, if available.
