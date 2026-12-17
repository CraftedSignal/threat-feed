---
brief_id: brief-2026-12-17-http4s-websocket-dos-ghsa-jrxx-w2m8-5hf5
event_id: brief-2026-12-17-http4s-websocket-dos-ghsa-jrxx-w2m8-5hf5
revision: 1
activity_at: "2026-12-17T01:48:34Z"
title: 'http4s: Unbounded WebSocket message buffering denial of service (CVE-2026-69209)'
slug: 2026-12-http4s-websocket-dos-ghsa-jrxx-w2m8-5hf5
description: Http4s is vulnerable to a remote denial of service via memory exhaustion due to unbounded WebSocket message buffering and defragmentation in the shared decoder.
date: "2026-12-17T01:48:34Z"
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
  - http4s
products:
  - http4s-ember-core_2.12
  - http4s-ember-core_2.13
  - http4s-ember-core_3
product_versions:
  - product: http4s-ember-core_2.12
    range: < 0.23.35
  - product: http4s-ember-core_2.13
    range: < 0.23.35
  - product: http4s-ember-core_2.13
    range: '>= 1.0.0-M1, < 1.0.0-M47'
  - product: http4s-ember-core_3
    range: < 0.23.35
  - product: http4s-ember-core_3
    range: '>= 1.0.0-M1, < 1.0.0-M47'
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: A remote client that completes a WebSocket handshake against an http4s-blaze-server or http4s-ember-server endpoint can exhaust server memory with oversized frames or fragmented messages.
    confidence_band: high
cves:
  - id: CVE-2026-69209
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-jrxx-w2m8-5hf5
  - https://cveawg.mitre.org/api/cve/CVE-2026-69209
  - https://www.rfc-editor.org/info/rfc6455/#section-5.4
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify WebSocket sessions associated with high-frequency fragmented frames or exceptionally large individual frame headers directed at http4s-blaze-server or http4s-ember-server endpoints that correlate with rapid spikes in process memory utilization.
      technique_id: T1499
      data_needed:
        - Network connection metadata
        - Application memory usage metrics
        - HTTP/WebSocket request headers and frame length declarations
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: A remote client that completes a WebSocket handshake against an http4s-blaze-server or http4s-ember-server endpoint can exhaust server memory with oversized frames or fragmented messages.
  mitigation_plan:
    - priority: immediate
      action: Upgrade http4s-ember-core_2.12, http4s-ember-core_2.13, and http4s-ember-core_3 to versions 0.23.35 or 1.0.0-M47.
      evidence: This issue is fixed in versions 0.23.35 and 1.0.0-M47.
    - priority: short_term
      action: Configure the max websocket message size using EmberServerBuilder.withMaxWebSocketMessageSize.
      evidence: The patched decoder applies a configurable 64 MiB default limit to individual frames and defragmented messages through EmberServerBuilder.withMaxWebSocketMessageSize.
---

## Overview
Http4s, a Scala interface for HTTP services, is affected by a memory exhaustion vulnerability (CVE-2026-69209) in its shared WebSocket decoder. The vulnerability arises because the defragmentation logic accumulates fragments without a defined limit, and the frame transcoder accepts message lengths up to Int.MaxValue. A remote, unauthenticated client can complete a WebSocket handshake and send oversized or fragmented messages, leading to server memory exhaustion in environments using http4s-blaze-server or http4s-ember-server.

## Impact
Successful exploitation leads to a denial of service (DoS) on the target server by exhausting system memory. The issue affects any server configuration exposing a WebSocket endpoint.

## Recommendation
Upgrade the affected http4s packages to the patched versions: 
- Upgrade http4s-ember-core_2.12, 2.13, or 3 to 0.23.35 or later.
- Upgrade http4s-ember-core_2.13 or 3 to 1.0.0-M47 or later.

In environments using EmberServerBuilder, administrators should leverage the newly introduced `withMaxWebSocketMessageSize` configuration to set an appropriate memory limit for individual frames and defragmented messages (the default is set to 64 MiB in patched versions).
