---
brief_id: brief-2026-12-10-apollo-router-denial-of-service-ghsa-gr6h-4wpf-xp52
event_id: brief-2026-12-10-apollo-router-denial-of-service-ghsa-gr6h-4wpf-xp52
revision: 1
activity_at: "2026-12-10T00:43:18Z"
title: 'Apollo Router: Denial-of-service via duplicate @defer labels (CVE-2026-102287)'
slug: 2026-12-apollo-router-denial-of-service-ghsa-gr6h-4wpf-xp52
description: Apollo Router contains a denial-of-service vulnerability in the query planner triggered by nested @defer fragments with identical labels, resulting in unbounded recursion and process termination.
date: "2026-12-10T00:43:18Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: not_observed
source_assessment: {}
cpes:
  - cpe:2.3:a:apollographql:router:*:*:*:*:*:*:*:*
vendors:
  - apollographql
products:
  - router
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: When an operation contains two nested @defer inline fragments sharing an identical label value, the query planner enters unbounded recursion, resulting in a stack overflow and abnormal termination of the affected process.
cves:
  - id: CVE-2026-102287
    cvss: 7.5
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-gr6h-4wpf-xp52
  - https://cveawg.mitre.org/api/cve/CVE-2026-102287
  - https://www.apollographql.com/docs/graphos/routing/operations/defer
action_plan:
  hunt_leads:
    - lead: Identify GraphQL requests containing multiple nested '@defer' directives that share an identical 'label' argument, which triggers unbounded recursion in the query planner.
      technique_id: T1499
      data_needed:
        - GraphQL request body/query string
        - Apollo Router process crash logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: When an operation contains two nested @defer inline fragments sharing an identical label value, the query planner enters unbounded recursion, resulting in a stack overflow and abnormal termination of the affected process.
---

## Overview
Apollo Router is vulnerable to a denial-of-service (DoS) condition when processing GraphQL operations that contain two nested @defer inline fragments sharing an identical label value. This configuration causes the query planner to enter unbounded recursion, leading to a stack overflow and abnormal termination of the Apollo Router process. The issue can be triggered by any party capable of submitting GraphQL operations to the supergraph. If an endpoint permits unauthenticated access, no authentication is required to trigger this condition.

## Impact
This vulnerability results in the denial of service of the affected Router instance, which may persist until the process is restarted or recovers based on the deployment's fault-tolerance configuration. The vulnerability does not permit unauthorized data access, data modification, or code execution.

## Recommendation
- Upgrade to Apollo Router v2.16.1 or later (for the latest release line).
- Upgrade to Apollo Router v2.10.5 or later (for users on the v2.10 LTS release line).
- As an interim mitigation for users unable to upgrade, disable @defer support. Consult official Apollo documentation regarding the appropriate configuration for the specific version in use.
