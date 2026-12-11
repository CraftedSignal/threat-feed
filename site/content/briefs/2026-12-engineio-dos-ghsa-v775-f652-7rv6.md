---
brief_id: brief-2026-12-01-engineio-dos-ghsa-v775-f652-7rv6
event_id: brief-2026-12-01-engineio-dos-ghsa-v775-f652-7rv6
revision: 1
activity_at: "2026-12-01T09:42:15Z"
title: Engine.IO Denial of Service (CVE-2026-137200)
slug: 2026-12-engineio-dos-ghsa-v775-f652-7rv6
description: A denial-of-service vulnerability exists in Engine.IO due to unhandled socket errors during upgrade requests, which can lead to a Node.js process crash.
date: "2026-12-01T09:42:15Z"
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
  likelihood: likely
cpes:
  - cpe:2.3:a:socketio:engine.io:*:*:*:*:*:node.js:*:*
has_poc: true
vendors:
  - socketio
products:
  - engine.io
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: A Denial-of-Service (DoS) vulnerability exists in Engine.IO server due to unhandled socket errors when processing invalid upgrade requests.
cves:
  - id: CVE-2026-137200
    cvss: 7.5
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-v775-f652-7rv6
  - https://cveawg.mitre.org/api/cve/CVE-2026-137200
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify Node.js process exits occurring immediately after unexpected socket termination (ECONNRESET) on HTTP upgrade endpoints.
      technique_id: T1499
      data_needed:
        - Process exit logs
        - Application error logs
        - Network connection logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: A Denial-of-Service (DoS) vulnerability exists in Engine.IO server due to unhandled socket errors when processing invalid upgrade requests. If a client sends an upgrade request to a non-Engine.IO path and disconnects abruptly (e.g., via ECONNRESET)... the Node.js process crashes with an uncaught exception.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to engine.io 6.6.12 or later
      evidence: Fixed in engine.io@6.6.12
---

## Overview
A denial-of-service (DoS) vulnerability exists in the Engine.IO library due to unhandled socket errors. If an unauthenticated remote client sends an upgrade request to a path not managed by Engine.IO and then disconnects abruptly before the destruction timeout, the socket emits an 'error' event without an attached listener. This triggers an uncaught exception, resulting in the Node.js process crashing.

## Impact
Successful exploitation allows an unauthenticated attacker to cause a denial-of-service by triggering uncaught exceptions, leading to application crashes.

## Recommendation
- Upgrade to engine.io version 6.6.12 or later.
- As a temporary mitigation, register a global 'upgrade' handler on the underlying HTTP server to catch and handle socket errors manually.
