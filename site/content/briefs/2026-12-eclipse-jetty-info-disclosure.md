---
brief_id: brief-2026-12-16-eclipse-jetty-info-disclosure
event_id: brief-2026-12-16-eclipse-jetty-info-disclosure
revision: 1
activity_at: "2026-12-16T22:08:53Z"
title: 'Eclipse Jetty: Information disclosure vulnerability'
slug: 2026-12-eclipse-jetty-info-disclosure
description: The Eclipse Jetty web server is susceptible to an information disclosure vulnerability that can be exploited by an unauthenticated, remote attacker to gain access to sensitive information.
date: "2026-12-16T22:08:53Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass
vendors:
  - Eclipse Foundation
products:
  - Jetty
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2022-1595
action_plan:
  priority: elevated
  immediate_actions:
    - action: Inventory all web servers running Eclipse Jetty.
      owner: Asset Management Team
      due: "2026-12-18"
      evidence: Source identifies Eclipse Jetty as the target product.
  hunt_leads:
    - lead: Search web server access logs for anomalous requests or unexpected error codes (e.g., 4xx or 5xx) that might indicate attempted exploitation of request handling vulnerabilities.
      data_needed:
        - web_server_logs
        - http_status_codes
        - uri_paths
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The flaw is categorized as an information disclosure issue within a web server.
---

## Overview
A vulnerability has been identified in Eclipse Jetty that allows a remote, unauthenticated attacker to exploit the server for information disclosure. The BSI advisory confirms the presence of this security flaw but does not provide specific technical details regarding the vulnerable version, the affected endpoints, or the nature of the information exposed. No exploit code or evidence of active exploitation is documented at this time.

## Recommendation
- Inventory all instances of Eclipse Jetty within the environment to prepare for patching.
- Monitor the Eclipse Foundation security advisories for the official release of a patch or further technical specifications concerning the vulnerable versions.
- Restrict network access to management or administrative interfaces of web applications relying on Eclipse Jetty.
