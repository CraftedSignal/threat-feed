---
brief_id: brief-2026-12-10-d9-graphql-dos-ghsa-3hmc-phch-vq53
event_id: brief-2026-12-10-d9-graphql-dos-ghsa-3hmc-phch-vq53
revision: 2
activity_at: "2026-12-15T11:13:20Z"
revision_history:
  - revision: 2
    at: "2026-12-15T11:13:20Z"
    checksum: sha256:d0d4285eccb404d9aaa8968f831922ab69ff5d811d5aadc037822f7bdd1c4d0d
    summary: added coverage for @wbce-d9/api (<= 12.9.0) +1 products
    changed_fields:
      - action_plan
      - affected_products
      - lastmod
      - qa_status
      - references
      - ttps
      - updates
    source_urls:
      - https://github.com/advisories/GHSA-vj8w-6ggc-jp53
title: WBCE d9 GraphQL Alias Amplification Denial of Service
slug: 2026-12-d9-graphql-dos-ghsa-3hmc-phch-vq53
description: The d9 platform is vulnerable to an unauthenticated denial-of-service attack due to redundant execution of expensive GraphQL health check resolvers triggered by repeated aliases.
date: "2026-12-10T00:41:01Z"
lastmod: "2026-12-12T01:08:04Z"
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
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:wbce:d9_api:*:*:*:*:*:*:*:*
  - cpe:2.3:a:wbce:d9_directus9:*:*:*:*:*:*:*:*
vendors:
  - WBCE
products:
  - '@wbce-d9/api'
  - '@wbce-d9/directus9'
product_versions:
  - product: '@wbce-d9/api'
    range: <= 12.9.0
  - product: '@wbce-d9/directus9'
    range: <= 12.0.28
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: The health check resolver ran all backend checks (database connectivity, cache, storage writes, and SMTP verification) on every invocation... allowed an attacker to amplify resource consumption significantly... exhausting the database connection pool, storage I/O, and SMTP connections.
    confidence_band: high
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    subtechnique_id: T1499.001
    subtechnique_name: OS Exhaustion Flood
    evidence: A crafted payload uses inherited built-in method names to corrupt a shared JavaScript built-in... which now throws outside any request handler and terminates the server.
    confidence_band: high
references:
  - https://github.com/advisories/GHSA-3hmc-phch-vq53
  - https://github.com/advisories/GHSA-3422-566c-6jgv
  - https://github.com/directus/directus/pull/27992
  - https://github.com/advisories/GHSA-vj8w-6ggc-jp53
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
    - lead: Monitor web server logs for high frequency of POST requests to /utils/hash/verify or /utils/hash/generate by unauthenticated users or service accounts.
      data_needed:
        - webserver access logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The /utils/hash/generate and /utils/hash/verify HTTP endpoints (and their GraphQL and SDK equivalents) were reachable without authentication.
  mitigation_plan:
    - priority: immediate
      action: Upgrade @wbce-d9/api to 12.9.1 or later and @wbce-d9/directus9 to 12.0.29 or later.
      addresses: '@wbce-d9/api (<= 12.9.0), @wbce-d9/directus9 (<= 12.0.28)'
      evidence: 'Fixed in d9 by #527, released in @wbce-d9/api 12.9.1, @wbce-d9/directus9 12.0.29.'
  gaps:
    - Lack of specific WAF signatures for deep parameter payloads.
updates:
  - at: "2026-12-12T01:08:00Z"
    level: L2
    summary: added coverage for @wbce-d9/api (<= 12.9.0) +1 products
    sources:
      - ghsa
    source_urls:
      - https://github.com/advisories/GHSA-3422-566c-6jgv
  - at: "2026-12-12T01:08:04Z"
    level: L1
    summary: added coverage for @wbce-d9/api (<= 12.9.0) +1 products
    sources:
      - ghsa
    source_urls:
      - https://github.com/advisories/GHSA-vj8w-6ggc-jp53
---

## Overview
d9, which inherits code from Directus 9, contains a vulnerability in its GraphQL resolver implementation that fails to deduplicate resolver invocations within a single request. The GraphQL specification allows multiple field requests using aliases; because these are resolved independently by default, an attacker can craft a single query containing numerous aliases that each trigger an expensive health check. This health check performs resource-intensive operations including database connectivity verification, cache access, storage writes, and SMTP service validation.

## Attack Chain
An unauthenticated network-accessible attacker can submit a single GraphQL request containing multiple aliases to the system endpoint. Each alias triggers an independent execution of the backend health check, causing amplification of resource consumption.

## Impact
Successful exploitation results in service degradation or a complete outage due to database connection pool exhaustion, storage I/O saturation, and SMTP resource exhaustion. A single request is sufficient to trigger this condition.

## Recommendation
Upgrade to the fixed releases: for @wbce-d9/api, upgrade to 12.7.3 or later; for @wbce-d9/directus9, upgrade to 12.0.25 or later. The fix implements a request-scoped resolver deduplication mechanism where identical aliases in a single request share the result of the first execution.
