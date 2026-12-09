---
brief_id: brief-2026-12-09-d9-webhook-exposure-ghsa-783c-g97w-mq7q
event_id: brief-2026-12-09-d9-webhook-exposure-ghsa-783c-g97w-mq7q
revision: 1
activity_at: "2026-12-09T13:54:03Z"
title: Directus and @wbce-d9/api sensitive data exposure (CVE-2025-30353)
slug: 2026-12-d9-webhook-exposure-ghsa-783c-g97w-mq7q
description: A vulnerability in Directus and downstream @wbce-d9/api allows exposure of sensitive system and user information within API error responses triggered by failed webhook operations.
date: "2026-12-09T13:54:03Z"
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
cpes:
  - cpe:2.3:a:monospace:directus:*:*:*:*:*:node.js:*:*
vendors:
  - Directus
products:
  - '@wbce-d9/api'
  - Directus
product_versions:
  - product: '@wbce-d9/api'
    range: < 12.5.11
  - product: Directus
    range: '>= 9.12.0, < 11.5.0'
mitre_ttps:
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1005
    technique_name: Data from Local System
    evidence: The API response includes sensitive data, including environmental variables, sensitive API keys, user accountability information, and operational data.
cves:
  - id: CVE-2025-30353
    cvss: 8.6
    epss: 0.00526
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-783c-g97w-mq7q
  - https://cveawg.mitre.org/api/cve/CVE-2025-30353
  - https://github.com/advisories/GHSA-fm3h-p9wm-h74h
action_plan:
  priority: immediate_escalation
  hunt_leads:
    - lead: Identify HTTP 400 or 500 status code responses from the Directus/d9 API where the response body size is unusually large or contains sensitive keys like '$env', '$accountability', or 'FLOWS_ENV_ALLOW_LIST'.
      technique_id: T1005
      data_needed:
        - Web server access logs
        - API response body logs
        - HTTP status codes
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The API response includes sensitive data, including environmental variables, sensitive API keys, user accountability information, and operational data.
  mitigation_plan:
    - priority: immediate
      action: Upgrade @wbce-d9/api to 12.5.11 or later and Directus to 11.5.0 or later.
      evidence: 'Fixed in d9 by #400, released in @wbce-d9/api 12.5.11. Version 11.5.0 fixes the issue.'
  gaps:
    - No specific Sigma rule possible due to the nature of the application-level data exposure.
---

## Overview

Directus (version 9.12.0 and later, prior to 11.5.0) and the derived @wbce-d9/api (prior to 12.5.11) contain a security flaw where Flows configured with a Webhook trigger and the 'Data of Last Operation' response body can leak sensitive data. When a validation error occurs due to a failed condition, the resulting API response includes internal environment variables, API keys, user accountability objects (containing roles and user identifiers), and operational logs.

## Attack Chain

1. Attacker identifies a target Directus endpoint or Flow configured with a Webhook trigger.
2. Attacker interacts with the webhook, providing input data crafted to force a validation failure within a flow condition.
3. The application triggers a validation error.
4. The application processes the 'Data of Last Operation' response body, which includes internal state.
5. The application returns an API error response containing sensitive data (e.g., environment variables, API keys, accountability logs) to the requester.
6. Attacker exfiltrates this sensitive data from the HTTP response.

## Impact

Unintended exposure of sensitive data, including API keys, environment variables, and user account information, can lead to full system compromise or further unauthorized access to integrated services.

## Recommendation

* Upgrade @wbce-d9/api to version 12.5.11 or later.
* Upgrade Directus to version 11.5.0 or later.
* Review and audit existing Flows that use the Webhook trigger and 'Data of Last Operation' response body configuration for potential exposure of sensitive output fields until patches are applied.
