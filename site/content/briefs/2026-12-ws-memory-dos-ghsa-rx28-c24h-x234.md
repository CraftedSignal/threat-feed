---
brief_id: brief-2026-12-31-ws-memory-dos-ghsa-rx28-c24h-x234
event_id: brief-2026-12-31-ws-memory-dos-ghsa-rx28-c24h-x234
revision: 1
activity_at: "2026-12-31T18:38:02Z"
title: 'ws: Memory exhaustion denial-of-service (CVE-2026-162253)'
slug: 2026-12-ws-memory-dos-ghsa-rx28-c24h-x234
description: The ws WebSocket library is vulnerable to a memory exhaustion denial-of-service attack due to improper handling of fragmented WebSocket messages.
date: "2026-12-31T18:38:02Z"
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
cpes:
  - cpe:2.3:a:ws:ws:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - ws
products:
  - ws
product_versions:
  - product: ws
    range: < 5.2.9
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
    evidence: A peer can send an incomplete message in fragments and force the other peer to retain a larger backing buffer for each fragment... denying service to the process.
    confidence_band: high
cves:
  - id: CVE-2026-162253
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-rx28-c24h-x234
  - https://cveawg.mitre.org/api/cve/CVE-2026-162253
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify WebSocket server processes experiencing abnormal, sustained growth in memory utilization (specifically ArrayBuffer allocation) following incoming 'Upgrade' requests. Look for connections that transmit a high volume of fragmented frames (non-final fragments) without completing the message, correlating with process-level memory exhaustion.
      technique_id: T1499
      data_needed:
        - process.memory_usage
        - net.connection.bytes_received
        - ws.fragment_count
        - ws.upgrade_requests
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: A peer can send an incomplete message in fragments and force the other peer to retain a larger backing buffer for each fragment, of which only a few bytes count toward maxPayload, keeping those buffers alive until the message completes or memory is exhausted.
  mitigation_plan:
    - priority: immediate
      action: Upgrade ws to 5.2.9, 6.2.8, 7.5.15, or 8.23.2
      evidence: The vulnerability was fixed in ws@8.23.2 and backported to ws@7.5.15, ws@6.2.8, and ws@5.2.9.
    - priority: short_term
      action: Configure the maxFragments option in ws server instances
      evidence: Use the maxFragments option when possible to limit message fragmentation.
---

## Overview
ws, a WebSocket client and server library for Node.js, is vulnerable to a remote memory exhaustion denial-of-service (DoS) attack. The issue is triggered by sending specially crafted, incomplete fragmented WebSocket messages. Each small non-final fragment causes the receiver to retain a much larger backing buffer, which is not released until the full message is completed or the system exhausts memory. This vulnerability affects multiple version branches of the ws library.

## Impact
A remote, unauthenticated peer can force the application process to consume excessive memory, leading to a denial-of-service condition. Because only the fragment bytes are counted against the maxPayload configuration, attackers can bypass typical payload size limits.

## Recommendation
- Upgrade ws to version 5.2.9, 6.2.8, 7.5.15, or 8.23.2 or later, depending on the branch currently in use, to resolve the vulnerability.
- If patching is not immediately possible, configure the maxFragments option for WebSocket connections to a reasonable non-zero limit to restrict fragmentation; avoid setting this option to 0, which disables the limit.
