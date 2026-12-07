---
brief_id: brief-2026-12-07-node-tar-linkpath-dos-ghsa-343g-5v7x-x325
event_id: brief-2026-12-07-node-tar-linkpath-dos-ghsa-343g-5v7x-x325
revision: 1
activity_at: "2026-12-07T21:55:48Z"
title: 'node-tar: Denial of service via deeply nested linkpath (CVE-2026-140118)'
slug: 2026-12-node-tar-linkpath-dos-ghsa-343g-5v7x-x325
description: An unconstrained O(n^2) computational complexity in node-tar's async path reservation process allows unauthenticated attackers to crash the Node.js event loop and trigger a fatal memory error using crafted tar archives.
date: "2026-12-07T21:55:48Z"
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
  validation_status: Verified by provided technical proof and CVE metadata.
cpes:
  - cpe:2.3:a:isaacs:node_tar:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - isaacs
products:
  - node-tar
product_versions:
  - product: node-tar
    range: < 8.0.0
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    subtechnique_id: T1499.001
    subtechnique_name: OS Exhaustion Flood
    evidence: The O(n^2) work runs synchronously on the main thread inside the 'entry' handler (full event-loop freeze), then triggers an uncatchable process crash.
    confidence_band: high
cves:
  - id: CVE-2026-140118
    epss: 0.00517
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-343g-5v7x-x325
  - https://cveawg.mitre.org/api/cve/CVE-2026-140118
action_plan:
  priority: immediate_escalation
  immediate_actions:
    - action: Upgrade npm/tar to 8.0.0 or later on all identified systems.
      owner: Application Security / DevOps
      due: Immediate
      evidence: Official GHSA fix announcement.
  hunt_leads:
    - lead: 'Identify services in the environment using node-tar and monitor for processes crashing with exit code 134 (SIGABRT) or log entries indicating ''FATAL ERROR: Ineffective mark-compacts near heap limit''.'
      data_needed:
        - Process exit logs
        - Application crash logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: PoC testing confirmed process exit 134 on heap-OOM.
---

## Overview
node-tar (versions prior to 8.0.0) contains a denial of service vulnerability affecting the asynchronous extraction path (`tar.x`, `tar.extract`). The issue stems from the `PathReservations.getDirs()` function, which performs quadratic O(n^2) path normalization on `entry.linkpath` components without enforcing a depth or length bound. An attacker can supply a malicious tar archive containing a GNU 'K' long-linkpath meta entry with an extremely high number of path components. This operation consumes excessive CPU and heap memory on the main thread, resulting in a permanent event-loop freeze and an uncatchable Node.js process crash (`SIGABRT`, exit code 134).

## Attack Chain
1. **Payload Creation:** Attacker crafts a 42 KB uncompressed tar archive containing a GNU 'K' meta entry with ~20,000 single-character components (~900 KB) followed by a link entry.
2. **Archive Submission:** The archive is delivered to a service using the default `tar.x` async path for processing (e.g., CI artifact restores, import handlers).
3. **Parsing Bypass:** The `maxMetaEntrySize` check (1 MB) accepts the long linkpath. The existing `maxDepth` check in `[CHECKPATH]` only validates `entry.path`, allowing the deep `entry.linkpath` to pass through.
4. **Trigger:** The Node.js application executes the extract function, which calls `[ONENTRY]` and routes the malicious entry to `[CHECKFS]`.
5. **Resource Exhaustion:** `PathReservations.reserve()` invokes `getDirs()`, which attempts to build ancestor directory strings in memory. This causes massive O(n^2) allocations and CPU usage.
6. **Service Impact:** The main thread event loop freezes, and the Node.js process exhausts the heap, triggering an uncatchable fatal error that terminates the process.

## Impact
Successful exploitation causes an immediate, uncatchable process-wide denial of service. The vulnerability affects services that extract untrusted tar archives on POSIX hosts using standard async extraction methods. The crash cannot be intercepted by application-level handlers like `try/catch` or `process.on('uncaughtException')`.

## Recommendation
- Upgrade `node-tar` to version 8.0.0 or later immediately.
- If an upgrade is not immediately possible, implement strict sanitization for incoming tar files, ensuring that path component counts and linkpath lengths are validated before being passed to `node-tar` extract functions.
- Review all internal services performing automated tar extraction on untrusted data to ensure they are configured to run with restricted resources or isolated execution environments.
