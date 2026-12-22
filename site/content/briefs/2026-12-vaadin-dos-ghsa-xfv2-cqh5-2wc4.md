---
brief_id: brief-2026-12-22-vaadin-dos-ghsa-xfv2-cqh5-2wc4
event_id: brief-2026-12-22-vaadin-dos-ghsa-xfv2-cqh5-2wc4
revision: 1
activity_at: "2026-12-22T02:39:35Z"
title: Vaadin Framework 8 Session Lock Denial of Service (CVE-2026-110803)
slug: 2026-12-vaadin-dos-ghsa-xfv2-cqh5-2wc4
description: A session lock vulnerability in Vaadin Framework 8 allows an unauthenticated attacker to cause application-wide denial of service by exhausting the thread pool.
date: "2026-12-22T02:39:35Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
tags:
  - denial-of-service
  - CVE-2026-110803
vendors:
  - Vaadin
products:
  - framework
  - vaadin-server
  - vaadin-server-mpr-jakarta
product_versions:
  - product: vaadin-server
    range: '>= 8.16.0, < 8.32.2'
  - product: vaadin-server-mpr-jakarta
    range: '>= 8.18.0, < 8.32.2'
cves:
  - id: CVE-2026-110803
    epss: 0.00337
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-xfv2-cqh5-2wc4
  - https://cveawg.mitre.org/api/cve/CVE-2026-110803
rules:
  - title: Detect CVE-2026-110803 exploitation attempts
    description: Detects incoming HTTP requests where the 'v-uiId' parameter contains non-numeric characters, which are indicative of attempts to trigger the session lock vulnerability in Vaadin Framework 8.
    platform: sigma
    severity: high
    tactics:
      - impact
    techniques:
      - T1499
    data_sources:
      - webserver
rules_count: 1
action_plan:
  priority: immediate_escalation
  owners:
    - Infrastructure/Web Operations
    - Application Security
  immediate_actions:
    - action: Upgrade affected Vaadin Framework components to version 8.32.2 or later.
      owner: Application Security
      due: Immediate
      evidence: Fixed in version 8.32.2 according to advisory.
  mitigation_plan:
    - priority: immediate
      action: Override VaadinServlet.service() to reject non-numeric v-uiId parameters.
      owner: Application Development
      addresses: CVE-2026-110803
      evidence: 'Source suggests workaround: Reject requests whose v-uiId parameter is not an integer.'
---

## Overview
Vaadin Framework 8 is vulnerable to a denial of service attack due to improper handling of the 'v-uiId' request parameter. The method VaadinService.requestEnd() locks the user session and attempts to read 'v-uiId' outside of the release block. If a request provides a non-numeric 'v-uiId', an exception is thrown, preventing the lock from being released. Any subsequent requests for that session will block indefinitely. An attacker can repeatedly trigger this behavior to exhaust the application thread pool and render the service unavailable. No authentication is required, as a valid session cookie can be obtained by any client.

## Impact
Successful exploitation leads to a total denial of service by causing thread pool exhaustion. Persistent locks cannot be cleared without restarting the application.

## Recommendation
- Upgrade Vaadin Framework 8 components to version 8.32.2 or later.
- As a temporary workaround, intercept requests in a custom VaadinServlet.service() override and reject any requests where the 'v-uiId' parameter is not an integer by returning a 400 Bad Request status code.
