---
brief_id: brief-2026-12-12-convex-helpers-index-bypass-ghsa-g5c8-w9fp-h5vm
event_id: brief-2026-12-12-convex-helpers-index-bypass-ghsa-g5c8-w9fp-h5vm
revision: 1
activity_at: "2026-12-12T01:08:30Z"
title: 'Convex Helpers: Pagination index range constraint bypass'
slug: 2026-12-convex-helpers-index-bypass-ghsa-g5c8-w9fp-h5vm
description: The convex-helpers library contains a vulnerability in its pagination helpers that allows an attacker to bypass index range constraints by supplying a crafted cursor.
date: "2026-12-12T01:08:30Z"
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
has_poc: true
vendors:
  - Convex
products:
  - convex-helpers
product_versions:
  - product: convex-helpers
    range: < 0.1.127
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An attacker can read documents belonging to another user by calling api.documents.getMyDocuments with the following arguments.
references:
  - https://github.com/advisories/GHSA-g5c8-w9fp-h5vm
action_plan:
  priority: immediate_escalation
  immediate_actions:
    - action: Update convex-helpers dependency to 0.1.127 or later
      due: immediate
  hunt_leads:
    - lead: Monitor for anomalous or out-of-range pagination cursor usage in API logs
      data_needed:
        - API request logs
        - application-level logs for function calls
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The attacker supplies a cursor that was issued for a different query or crafts one by hand to escape the index range.
  mitigation_plan:
    - priority: immediate
      action: Apply server-side patch or ensure convex-helpers update is deployed
      evidence: The Convex platform applied a best-effort server-side mitigation on 2026-10-07, but updating the library is recommended.
---

## Overview

The `paginate()` method within the `stream` and `paginator` helpers of the `convex-helpers` npm package fails to validate user-provided `cursor` or `endCursor` values against declared index ranges. Because these cursors are plain JSON-encoded index keys, an attacker can supply a custom or out-of-range cursor that causes the helper to execute queries outside of the intended scope. This vulnerability allows potential unauthorized access to database documents restricted by index bounds, such as those scoped by user IDs.

## Attack Chain

1. The attacker identifies a target Convex function that uses `convex-helpers` for pagination and exposes `paginationOpts` to client input.
2. The attacker crafts a malicious cursor or reuses a valid cursor from a different query context.
3. The attacker submits the crafted cursor to the target endpoint.
4. The vulnerable `narrow()` function fails to check if the cursor lies within the index range declared in the query.
5. The `splitRange()` function incorrectly decomposes the range and generates index queries that lack the intended restrictive constraints.
6. The database returns rows from outside the intended range, which are then exposed to the attacker.

## Impact

An attacker can read documents outside of the authorized index range, potentially accessing the entire table. If a mutation uses the results of an affected query to perform writes, unauthorized modification of data is theoretically possible, although no such instances are currently known. Convex Cloud deployments received a server-side mitigation, but updating the library remains the primary fix.

## Recommendation

* Update `convex-helpers` to version 0.1.127 or newer immediately.
* If using first-party Convex components (Agent, RAG, Workflow, R2, AI Budget, or Table History), ensure they are updated to versions that enforce the minimum `convex-helpers` requirement.
* Review server-side code to identify instances where `paginator` or `.paginate()` are used with client-controlled `paginationOpts`.
