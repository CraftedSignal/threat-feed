---
brief_id: brief-2026-12-01-node-tar-sync-stream-hang-ghsa-25mm-r35j-6hgm
event_id: brief-2026-12-01-node-tar-sync-stream-hang-ghsa-25mm-r35j-6hgm
revision: 1
activity_at: "2026-12-01T21:23:34Z"
title: node-tar synchronous stream extraction denial of service (CVE-2026-140252)
slug: 2026-12-node-tar-sync-stream-hang-ghsa-25mm-r35j-6hgm
description: The node-tar library improperly manages an internal pending counter during synchronous stream extraction, allowing a single failing entry to cause an indefinite process hang.
date: "2026-12-01T21:23:34Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:isaacs:node-tar:*:*:*:*:*:node.js:*:*
vendors:
  - isaacs
products:
  - node-tar
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: A single failing entry therefore drives PENDING to -1. Because [MAYBECLOSE] requires exactly 0, the negative counter permanently suppresses end / finish / close.
cves:
  - id: CVE-2026-140252
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-25mm-r35j-6hgm
  - https://cveawg.mitre.org/api/cve/CVE-2026-140252
action_plan:
  hunt_leads:
    - lead: Identify application processes utilizing the node-tar library that exhibit long-running or stalled 'UnpackSync' operations immediately following a 'TAR_ENTRY_ERROR' warning event. Monitor for processes that remain active indefinitely without emitting 'end', 'finish', or 'close' signals when processing archive data.
      technique_id: T1499
      data_needed:
        - Application/Process logs
        - Performance counters (process duration)
        - Application library debug logs for node-tar
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A single failing entry drives PENDING to -1. Because [MAYBECLOSE] requires exactly 0, the negative counter permanently suppresses end / finish / close.
---

## Overview
node-tar is a tar archive manipulation library for Node.js. In versions 7.5.22 up to, but excluding, 8.0.0, the `UnpackSync` class fails to correctly manage an internal pending counter during synchronous stream extraction. When a non-fatal entry error occurs (such as a hardlink with a non-existent target), `UnpackSync` incorrectly executes a decrement operation. This causes the counter to become negative, preventing the completion condition (`PENDING === 0`) from ever being met. 

## Impact
This vulnerability results in an availability denial-of-service where the consumer application hangs indefinitely, failing to emit `end`, `finish`, or `close` events after encountering a failing entry. The impact is limited to consumers piping data into `new UnpackSync()` or the stream returned by `tar.x({ sync: true })` without the `file` option. The default asynchronous API and the file-based synchronous API are not affected.

## Recommendation
Upgrade `node-tar` to version 8.0.0 or later to resolve the incorrect PEND/UNPEND counter management.
