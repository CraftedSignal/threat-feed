---
brief_id: brief-2026-12-01-react-router-dos-ghsa-2rq8-3rm6-2w8f
event_id: brief-2026-12-01-react-router-dos-ghsa-2rq8-3rm6-2w8f
revision: 2
activity_at: "2026-12-02T23:09:32Z"
revision_history:
  - revision: 2
    at: "2026-12-02T23:09:32Z"
    checksum: sha256:f0104b2d6500825b4a24cec6906bd6a655ea64b0d5096f385a773d2b286dc4e9
    summary: poc_available
    changed_fields:
      - cve_verification
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=BAE8AD46-28AD-56EF-8E07-340B904CB4D3&utm_source=rss&utm_medium=rss
title: 'React Router: Unauthenticated denial of service (CVE-2026-139995)'
slug: 2026-12-react-router-dos-ghsa-2rq8-3rm6-2w8f
description: React Router versions 7.x and 8.x are vulnerable to a denial-of-service condition via unbounded route-manifest path expansion during server-side rendering.
date: "2026-12-01T09:42:35Z"
lastmod: "2026-12-02T23:09:00Z"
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
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=BAE8AD46-28AD-56EF-8E07-340B904CB4D3&utm_source=rss&utm_medium=rss
vendors:
  - React Router
products:
  - react-router
product_versions:
  - product: react-router
    range: '>= 7.0.0, < 7.18.5'
  - product: react-router
    range: '>= 8.0.0, < 8.5.1'
cve_verification:
  CVE-2026-139995:
    status: unavailable
    source: cve_program
    checked_at: 2026-12-02T23:09:00.958333442Z
cves:
  - id: CVE-2026-139995
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-2rq8-3rm6-2w8f
  - https://sploitus.com/exploit?id=BAE8AD46-28AD-56EF-8E07-340B904CB4D3&utm_source=rss&utm_medium=rss
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Monitor server logs and performance metrics for anomalous spikes in CPU or memory usage associated with SSR or RSC endpoint requests.
      data_needed:
        - webserver_performance_metrics
        - application_logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: React Router applications performing server-side route discovery may consume excessive server resources when processing specially crafted requests, potentially resulting in denial of service.
  mitigation_plan:
    - priority: immediate
      action: Upgrade react-router to 7.18.5 or 8.5.1 or later.
      addresses: CVE-2026-139995
      evidence: 'npm/react-router | vulnerable: >= 7.0.0, < 7.18.5; npm/react-router | vulnerable: >= 8.0.0, < 8.5.1'
updates:
  - at: "2026-12-02T23:09:00Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=BAE8AD46-28AD-56EF-8E07-340B904CB4D3&utm_source=rss&utm_medium=rss
---

## Overview
React Router applications are vulnerable to a denial-of-service (DoS) condition when performing server-side rendering or handling RSC data requests. Specially crafted requests can trigger unbounded route-manifest path expansion, resulting in excessive resource consumption. This affects applications in Framework mode with lazy route discovery enabled, as well as those utilizing unstable RSC Data or RSC Framework modes.

## Impact
Successful exploitation can cause an unauthenticated denial of service, leading to increased server resource consumption and potential service unavailability.

## Recommendation
- Update react-router to version 7.18.5 or later for the 7.x branch.
- Update react-router to version 8.5.1 or later for the 8.x branch.
- Monitor server resource usage, particularly CPU and memory utilization, for spikes following public-facing requests in environments utilizing SSR or RSC features.
