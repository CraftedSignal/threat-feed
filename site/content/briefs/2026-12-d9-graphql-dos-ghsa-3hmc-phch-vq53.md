---
brief_id: brief-2026-12-10-d9-graphql-dos-ghsa-3hmc-phch-vq53
event_id: brief-2026-12-10-d9-graphql-dos-ghsa-3hmc-phch-vq53
revision: 1
activity_at: "2026-12-10T00:41:01Z"
title: WBCE d9 GraphQL Alias Amplification Denial of Service
slug: 2026-12-d9-graphql-dos-ghsa-3hmc-phch-vq53
description: The d9 platform is vulnerable to an unauthenticated denial-of-service attack due to redundant execution of expensive GraphQL health check resolvers triggered by repeated aliases.
date: "2026-12-10T00:41:01Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:wbce:d9_api:*:*:*:*:*:*:*:*
  - cpe:2.3:a:wbce:d9_directus9:*:*:*:*:*:*:*:*
vendors:
  - WBCE
products:
  - '@wbce-d9/api'
  - '@wbce-d9/directus9'
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: The health check resolver ran all backend checks (database connectivity, cache, storage writes, and SMTP verification) on every invocation... allowed an attacker to amplify resource consumption significantly... exhausting the database connection pool, storage I/O, and SMTP connections.
references:
  - https://github.com/advisories/GHSA-3hmc-phch-vq53
action_plan:
  hunt_leads:
    - lead: Identify unusually large GraphQL requests targeting the system endpoint by analyzing request payloads for repetitive alias patterns (e.g., repeating the health check field multiple times within a single query body).
      technique_id: T1499
      data_needed:
        - Web server access logs
        - HTTP request body
        - Application-layer request inspection
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The health check resolver ran all backend checks (database connectivity, cache, storage writes, and SMTP verification) on every invocation. Combined with unauthenticated access... this allowed an attacker to amplify resource consumption significantly from a single HTTP request.
---

## Overview
d9, which inherits code from Directus 9, contains a vulnerability in its GraphQL resolver implementation that fails to deduplicate resolver invocations within a single request. The GraphQL specification allows multiple field requests using aliases; because these are resolved independently by default, an attacker can craft a single query containing numerous aliases that each trigger an expensive health check. This health check performs resource-intensive operations including database connectivity verification, cache access, storage writes, and SMTP service validation.

## Attack Chain
An unauthenticated network-accessible attacker can submit a single GraphQL request containing multiple aliases to the system endpoint. Each alias triggers an independent execution of the backend health check, causing amplification of resource consumption.

## Impact
Successful exploitation results in service degradation or a complete outage due to database connection pool exhaustion, storage I/O saturation, and SMTP resource exhaustion. A single request is sufficient to trigger this condition.

## Recommendation
Upgrade to the fixed releases: for @wbce-d9/api, upgrade to 12.7.3 or later; for @wbce-d9/directus9, upgrade to 12.0.25 or later. The fix implements a request-scoped resolver deduplication mechanism where identical aliases in a single request share the result of the first execution.
