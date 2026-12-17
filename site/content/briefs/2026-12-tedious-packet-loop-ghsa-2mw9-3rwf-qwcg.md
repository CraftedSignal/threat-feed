---
brief_id: brief-2026-12-15-tedious-packet-loop-ghsa-2mw9-3rwf-qwcg
event_id: brief-2026-12-15-tedious-packet-loop-ghsa-2mw9-3rwf-qwcg
revision: 1
activity_at: "2026-12-15T16:03:44Z"
title: 'tedious: Infinite loop in OutgoingMessageStream (CVE-2026-150442)'
slug: 2026-12-tedious-packet-loop-ghsa-2mw9-3rwf-qwcg
description: The tedious TDS client library is vulnerable to a denial-of-service attack due to an infinite loop caused by unvalidated PACKET_SIZE values sent during the login handshake.
date: "2026-12-15T16:03:44Z"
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
  validation_status: test_defined
cpes:
  - cpe:2.3:a:tediousjs:tedious:*:*:*:*:*:*:*:*
has_poc: true
tags:
  - attack.impact
  - TA0040
vendors:
  - tediousjs
products:
  - tedious
product_versions:
  - product: tedious
    range: <= 20.4.0
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: The client spins forever in OutgoingMessageStream or exhausts the heap, and the Node.js process stops serving.
    confidence_band: high
cves:
  - id: CVE-2026-150442
    cvss: 5.9
    epss: 0.00958
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-2mw9-3rwf-qwcg
  - https://cveawg.mitre.org/api/cve/CVE-2026-150442
  - https://github.com/tediousjs/tedious/pull/1852
  - https://github.com/tediousjs/tedious/releases/tag/v20.4.1
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify Node.js processes utilizing the 'tedious' package that experience sudden, sustained 100% CPU utilization concurrent with an incoming TDS (Tabular Data Stream) connection. Monitor for process heap exhaustion or unresponsive event loops immediately following a login attempt initiated by a remote SQL server source.
      technique_id: T1499
      data_needed:
        - Process CPU usage metrics
        - Process memory/heap usage
        - Network connection logs (Source IP/Port)
        - Application-level logs for 'tedious' package activity
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The client spins forever in OutgoingMessageStream or exhausts the heap, and the Node.js process stops serving. Because the loop blocks the event loop, the whole process and every other connection and request it serves are affected.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to tedious 20.4.1 or later
      evidence: Fixed in tedious 20.4.1. tedious now rejects packet sizes outside the 512 - 32767 range allowed by the TDS protocol.
    - priority: short_term
      action: Enable server certificate validation and encryption for all database connections
      evidence: 'If you can''t upgrade right away, connect only to trusted servers with encrypt: true (or strict) and certificate validation on (trustServerCertificate: false), so a network attacker can''t impersonate the server.'
---

## Overview

The tedious library (versions 0.0.5 through 20.4.0) contains an infinite loop vulnerability in the `OutgoingMessageStream._write()` function. This issue arises when a client receives a malicious ENVCHANGE PACKET_SIZE token during the login process. The library fails to perform bounds checking on the packet size value, allowing a server - or an attacker impersonating one - to trigger an infinite loop by providing a packet size of 8 or less. This loop runs synchronously, causing the Node.js event loop to block and exhausting memory, which results in a denial-of-service for the entire process.

## Attack Chain

1. An attacker initiates a connection to a client using the tedious library, or intercepts an existing connection, by impersonating a SQL Server.
2. The attacker sends a crafted ENVCHANGE PACKET_SIZE token with a value of 8 or less during the initial login handshake.
3. The tedious library fails to validate the received value and assigns it to `outgoingMessageStream.packetSize`.
4. The `OutgoingMessageStream._write()` function attempts to split outgoing data based on this value.
5. The calculation `packetSize - 8` results in a value of 0 or negative, causing the internal processing loop to never terminate.
6. The Node.js event loop blocks synchronously, crashing or hanging the client application and all its concurrent connections.

## Impact

A successful attack results in a complete denial-of-service for the Node.js process using the affected library. Because the blocking occurs at the event loop level, every connection managed by the application is impacted, not just the malicious session. This vulnerability can be exploited prior to the completion of authentication.

## Recommendation

- Upgrade to tedious version 20.4.1 or later immediately.
- If an immediate upgrade is not possible, ensure all database connections utilize encryption (`encrypt: true`) and strictly validate server certificates (`trustServerCertificate: false`) to prevent network-based impersonation attacks.
