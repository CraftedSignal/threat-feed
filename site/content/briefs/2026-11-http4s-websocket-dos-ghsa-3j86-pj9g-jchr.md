---
brief_id: brief-2026-11-30-http4s-websocket-dos-ghsa-3j86-pj9g-jchr
event_id: brief-2026-11-30-http4s-websocket-dos-ghsa-3j86-pj9g-jchr
revision: 1
activity_at: "2026-11-30T18:28:05Z"
title: 'http4s: WebSocket decoder denial of service (CVE-2026-69210)'
slug: 2026-11-http4s-websocket-dos-ghsa-3j86-pj9g-jchr
description: A vulnerability in the http4s WebSocket decoder allows remote attackers to trigger an infinite loop and unbounded memory growth by sending a frame with a negative payload length, resulting in a denial of service.
date: "2026-11-30T18:28:05Z"
type: advisory
types:
  - advisory
severities:
  - low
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
  - http4s
products:
  - http4s-core (v0.23.x before 0.23.35, v1.0.x 1.0.0-M2 to 1.0.0-M46)
  - http4s-ember-server
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: A remote client that completes a WebSocket handshake through an Ember server can send such a frame, causing the decoder to return an empty frame without advancing its input. The decode loop then runs indefinitely, pins a worker at full CPU, and grows an ArrayBuffer without bound, resulting in denial of service.
cves:
  - id: CVE-2026-69210
    cvss: 7.5
    epss: 0.0063
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-3j86-pj9g-jchr
  - https://cveawg.mitre.org/api/cve/CVE-2026-69210
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify HTTP/WebSocket server worker processes (e.g., java/scala application threads associated with http4s-ember-server) exhibiting sustained 100% CPU utilization following a successfully established WebSocket connection.
      technique_id: T1499
      data_needed:
        - Process CPU usage metrics
        - Application thread state diagnostics
        - Network connection logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: A remote client that completes a WebSocket handshake through an Ember server can send such a frame, causing the decoder to return an empty frame without advancing its input. The decode loop then runs indefinitely, pins a worker at full CPU, and grows an ArrayBuffer without bound, resulting in denial of service.
  mitigation_plan:
    - priority: immediate
      action: Upgrade http4s-core to 0.23.35 or 1.0.0-M47 depending on the active release branch.
      evidence: This issue is fixed in versions 0.23.35 and 1.0.0-M47.
  gaps:
    - No specific WAF or signature-based detection exists for this low-level frame manipulation; upgrading the application library is the primary defense.
---

## Overview

Http4s, a Scala interface for HTTP services, contains a vulnerability in the `FrameTranscoder.bodyLength` component that impacts servers using `http4s-ember-server`. The decoder incorrectly permits negative 64-bit payload lengths, which causes the decoder to return an empty frame without advancing the input buffer. This behavior initiates an uninterruptible infinite decode loop, leading to sustained 100% CPU utilization on a worker thread and unbounded growth of an `ArrayBuffer`.

## Impact

Successful exploitation results in a denial of service. A single crafted WebSocket frame can cause a worker thread to pin at 100% CPU usage and lead to memory exhaustion via uncontrolled `ArrayBuffer` expansion.

## Recommendation

Upgrade to the fixed versions for your respective branch to mitigate the vulnerability:
- For the 0.23.x branch: Upgrade `http4s-core` to 0.23.35 or later.
- For the 1.0.x branch: Upgrade `http4s-core` to 1.0.0-M47 or later.
