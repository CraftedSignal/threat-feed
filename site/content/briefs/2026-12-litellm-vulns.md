---
brief_id: brief-2026-12-17-litellm-vulns
event_id: brief-2026-12-17-litellm-vulns
revision: 2
activity_at: "2026-12-18T14:51:40Z"
revision_history:
  - revision: 2
    at: "2026-12-18T14:51:40Z"
    checksum: sha256:eb184d1d3b3a1f1dc4aee2f498b8d86a7e01913c8ca0d9e17ad16e7b2fd9cd98
    summary: added coverage for LiteLLM
    changed_fields:
      - action_plan
      - affected_os
      - affected_products
      - content
      - lastmod
      - priority_score
      - priority_signals
      - references
      - rules
      - severity
      - summary
      - title
      - ttps
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5403
title: 'LiteLLM Proxy: Multiple Vulnerabilities Enabling Administrative Takeover and Credential Exposure'
slug: 2026-12-litellm-vulns
description: Multiple vulnerabilities in the LiteLLM proxy allow callers with valid keys to achieve administrative access, steal AI provider API keys, and execute commands within the proxy container.
date: "2026-12-17T15:38:43Z"
lastmod: "2026-12-18T14:51:03Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass_with_fixes
vendors:
  - LiteLLM
products:
  - LiteLLM
  - LiteLLM Proxy
product_versions:
  - product: LiteLLM Proxy
    range: < 1.114.1
affected_os:
  - linux
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: A crafted value in one of those fields could change the database query the proxy ran, letting a caller with any valid key create a proxy_admin user and a key for it.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552.001
    technique_name: Credentials In Files
    evidence: A caller with any virtual key... could point a provider request at an address of their choosing and receive the provider API key configured for the model.
    confidence_band: high
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5362
  - https://thehackernews.com/2026/12/critical-litellm-proxy-flaws-enable.html
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5403
rules:
  - title: Detect LiteLLM Credential Exposure Attempt via Mixed-Case Content-Type
    description: Detects potential exploitation attempts targeting the credential exposure vulnerability by identifying requests with non-lowercase Content-Type headers directed at the LiteLLM proxy.
    platform: sigma
    severity: high
    tactics:
      - initial_access
    data_sources:
      - webserver
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Patch all LiteLLM proxy deployments to versions 1.108.33, 1.112.9, 1.113.7, or 1.114.1.
      owner: IT Operations
      due: 24h
      evidence: Maintainer security advisories confirm these versions contain the full set of fixes.
    - action: Inventory all deployed instances of LiteLLM.
      owner: Asset Management Team
      evidence: Inventorying the named product is a prerequisite for patching or monitoring.
  hunt_leads:
    - lead: Monitor proxy server logs for unusual activity, unauthorized administrative commands, or unexpected process execution patterns originating from the LiteLLM proxy process.
      data_needed:
        - Web server logs
        - Process creation logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The source identifies potential for remote arbitrary code execution and privilege escalation via the proxy process.
  mitigation_plan:
    - priority: immediate
      action: Inventory all deployments of LiteLLM to assess exposure and ensure monitoring is active.
      evidence: Source identifies multiple vulnerabilities that require organizational awareness.
    - priority: immediate
      action: Implement the suggested reverse-proxy stopgap to block mixed-case Content-Type headers.
      owner: IT Operations
      addresses: Credential exposure vulnerability
      evidence: The advisory recommends rejecting requests with non-lowercase Content-Type as a stopgap.
  gaps:
    - Lack of specific CVE IDs or affected version ranges hinders targeted patching.
updates:
  - at: "2026-12-18T14:49:47Z"
    level: L3
    summary: severity → critical; OS linux
    sources:
      - the-hacker-news
    source_urls:
      - https://thehackernews.com/2026/12/critical-litellm-proxy-flaws-enable.html
  - at: "2026-12-18T14:51:03Z"
    level: L1
    summary: added coverage for LiteLLM
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5403
---

## Overview

LiteLLM maintainers have disclosed five security vulnerabilities in the LiteLLM open-source AI gateway. The vulnerabilities include flaws in request authentication, logging, and Model Context Protocol (MCP) server handling. Two of the disclosed flaws are rated critical, with CVSS scores of 9.9 and 9.8. These issues can result in administrative takeover, the exfiltration of sensitive environment variables including the master key and database credentials, and potential command execution. No CVE identifiers were assigned to these vulnerabilities.

## Impact

Exploitation can lead to full administrative control of the proxy gateway, theft of AI provider API keys and cloud credentials, and unauthorized command execution. Furthermore, vulnerabilities in the spend-logging logic allow callers to forge spend records, potentially causing a denial-of-service by triggering a budget-limit breach that blocks all model requests.

## Recommendation

- Upgrade to one of the fixed releases: 1.108.33, 1.112.9, 1.113.7, or 1.114.1.
- If patching is delayed, apply the following stopgaps:
 - Credential Exposure: Configure reverse proxies or load balancers to reject requests where the Content-Type header is not strictly lowercase.
 - Escalation Chain: Disable spend logs (disable_spend_logs=true) and error logs (disable_error_logs=true) and avoid the use of custom_code guardrails.
 - MCP Issues: Explicitly define endpoints for OAuth MCP servers instead of using automatic discovery, and decommission untrusted servers.
