---
brief_id: brief-2026-12-12-circleci-mcp-server-auth-ghsa-xv5j-cwgj-22r4
event_id: brief-2026-12-12-circleci-mcp-server-auth-ghsa-xv5j-cwgj-22r4
revision: 2
activity_at: "2026-12-12T01:07:18Z"
revision_history:
  - revision: 2
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:a3969423cbd91b7e200efe2a50a08f2bbc30a02ce70296ea951ddfd72cac74e9
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'CircleCI MCP Server: Remote transport authentication bypass (CVE-2026-95858)'
slug: 2026-12-circleci-mcp-server-auth-ghsa-xv5j-cwgj-22r4
description: An unauthenticated remote code execution vulnerability in CircleCI MCP Server allows network-adjacent attackers to bypass Host and Origin header checks and execute arbitrary pipelines when configured with shared-token access.
date: "2026-12-12T01:07:18Z"
lastmod: "2026-12-12T03:26:37Z"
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
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:circleci:mcp_server_circleci:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=21D618C8-226F-5ACB-8F33-10CBF930F8E6&utm_source=rss&utm_medium=rss
vendors:
  - CircleCI
products:
  - mcp-server-circleci
product_versions:
  - product: mcp-server-circleci
    range: < 0.19.2
  - product: mcp-server-circleci
    range: '>= 0.16.1, <= 0.19.1'
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: A network-adjacent, unauthenticated caller can invoke the /mcp tools with the server-held organization Personal API Token
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: including submitting arbitrary pipeline configuration, resulting in code execution in the organization CI environment
cve_verification:
  CVE-2026-95858:
    status: verified
    source: nvd
    checked_at: 2026-12-12T03:26:37.735805642Z
cves:
  - id: CVE-2026-95858
    epss: 0.01806
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-xv5j-cwgj-22r4
  - https://cveawg.mitre.org/api/cve/CVE-2026-95858
  - https://sploitus.com/exploit?id=21D618C8-226F-5ACB-8F33-10CBF930F8E6&utm_source=rss&utm_medium=rss
action_plan:
  priority: immediate_escalation
  hunt_leads:
    - lead: 'Identify HTTP requests to the /mcp endpoint originating from non-loopback IP addresses where the request does not include a valid authentication token. Focus on requests containing spoofed ''Host: localhost'' headers and missing ''Origin'' headers, which are indicative of an attacker bypassing the Host/Origin check to invoke tools like run_pipeline.'
      technique_id: T1190
      data_needed:
        - web_server_access_logs
        - network_flow_logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A network-adjacent, unauthenticated attacker could reach /mcp, pass the check, and invoke tools - including run_pipeline, which accepts arbitrary pipeline YAML - using the server's org PAT, yielding code execution in the org's CI.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to mcp-server-circleci 0.19.2 or later.
      evidence: 'Fixed in 0.19.2 (PR #185)'
    - priority: immediate
      action: Set REQUIRE_REQUEST_TOKEN=true in your environment configuration.
      evidence: Set REQUIRE_REQUEST_TOKEN=true (the default) so every request must present a valid CircleCI token.
    - priority: short_term
      action: Restrict binding to loopback address (MCP_BIND_HOST=127.0.0.1) if shared-token mode is required.
      evidence: If running shared-token mode, set MCP_BIND_HOST=127.0.0.1 (or otherwise ensure the port is not reachable outside a fully trusted network)
updates:
  - at: "2026-12-12T03:26:37Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=21D618C8-226F-5ACB-8F33-10CBF930F8E6&utm_source=rss&utm_medium=rss
---

## Overview

@circleci/mcp-server-circleci (v0.16.1 through v0.19.1) contains a critical security flaw in its remote transport implementation. When configured for shared-token deployment (REQUIRE_REQUEST_TOKEN=false), the server binds to all available network interfaces (0.0.0.0) and relies on flawed Host and Origin header checks for access control. Because these headers are fully controlled by the client, non-browser actors can bypass these checks. This enables an unauthenticated, network-adjacent attacker to invoke server tools, including the ability to run arbitrary pipeline configurations using the organization's Personal API Token (PAT). This results in code execution within the organization's CI environment with access to secrets and OIDC identities. This issue was addressed in version 0.19.2, which prevents the server from starting in insecure configurations unless explicitly opted into.

## Impact

An unauthenticated attacker on the same network can achieve remote code execution in the target CI environment. Successful exploitation grants the attacker access to all CI secrets and OIDC identities associated with the compromised organization's token.

## Recommendation

- Immediate: Upgrade @circleci/mcp-server-circleci to 0.19.2 or later.
- Immediate: If an immediate upgrade is not possible, set REQUIRE_REQUEST_TOKEN=true to force credential verification for every request.
- Mitigation: If operating in shared-token mode, restrict MCP_BIND_HOST to 127.0.0.1 to ensure the service is not accessible over the network.
