---
brief_id: brief-2026-12-01-http4s-smuggling-ghsa-p83c-4wj9-p6w9
event_id: brief-2026-12-01-http4s-smuggling-ghsa-p83c-4wj9-p6w9
revision: 1
activity_at: "2026-12-01T09:46:09Z"
title: 'http4s: Ember HTTP/1.1 request smuggling (CVE-2026-69217)'
slug: 2026-12-http4s-smuggling-ghsa-p83c-4wj9-p6w9
description: The http4s Ember HTTP/1.1 parser improperly handles duplicate Content-Length headers, enabling HTTP request smuggling (CL.CL desync) when deployed behind certain intermediary proxies.
date: "2026-12-01T09:46:09Z"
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
qa_status:
  verdict: pass
vendors:
  - http4s
products:
  - http4s-ember-core_2.12
  - http4s-ember-core_2.13
  - http4s-ember-core_3
product_versions:
  - product: http4s-ember-core_2.12
    range: < 0.23.35
  - product: http4s-ember-core_2.13
    range: < 0.23.35
  - product: http4s-ember-core_2.13
    range: '>= 1.0.0-M2, < 1.0.0-M47'
  - product: http4s-ember-core_3
    range: < 0.23.35
  - product: http4s-ember-core_3
    range: '>= 1.0.0-M2, < 1.0.0-M47'
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: When an Ember server is deployed behind a intermediary that frames on a different occurrence of the header, HTTP request smuggling (CL.CL desync) is possible.
cves:
  - id: CVE-2026-69217
    cvss: 8.7
    epss: 0.00499
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-p83c-4wj9-p6w9
  - https://cveawg.mitre.org/api/cve/CVE-2026-69217
  - https://www.rfc-editor.org/info/rfc9112/#section-6.3-2.5
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Search for incoming HTTP requests containing multiple 'Content-Length' headers, which is a requirement for the identified CL.CL smuggling vulnerability in the Ember HTTP/1.1 parser.
      technique_id: T1190
      data_needed:
        - web_server_access_logs
        - http_request_headers
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: When an Ember server is deployed behind a intermediary that frames on a different occurrence of the header, HTTP request smuggling (CL.CL desync) is possible.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to http4s 0.23.35 or 1.0.0-M47 for all affected ember-core artifacts.
      evidence: The issue is addressed in http4s-0.23.35.
    - priority: short_term
      action: Configure front-end intermediaries to reject requests with multiple Content-Length headers.
      evidence: Use a strictly-conformant intermediary that rejects differing Content-Length with 400
  gaps:
    - The source does not provide specific log-based indicators of request smuggling attempts.
---

## Overview

The http4s Ember HTTP/1.1 parser incorrectly handles requests containing multiple Content-Length headers by accepting the last value instead of rejecting the message as required by RFC 9112. When the library is used in a server configuration behind a keep-alive proxy that frames messages differently, an unauthenticated attacker can perform HTTP request smuggling, specifically a CL.CL desynchronization attack. The same vulnerability exists in the client-side parser, potentially impacting proxy deployments.

## Impact

- Front-end security bypass: Smuggled requests can reach restricted paths or execute methods blocked by the intermediary.
- Cross-user request/response hijacking: Attackers may concatenate smuggled content with subsequent user traffic on shared backend or persistent connections, allowing for header leakage (e.g., Authorization or Cookie tokens).
- Cache poisoning: Smuggled responses can be incorrectly associated with the next cache key in a proxy server.

## Recommendation

- Upgrade to http4s 0.23.35 or 1.0.0-M47 to address the parser logic.
- Ensure all intermediary proxies are strictly conformant with RFC 9112, rejecting requests with multiple, differing Content-Length headers with a 400 status code.
