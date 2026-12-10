---
brief_id: brief-2026-12-10-circleci-mcp-dns-rebinding-ghsa-jwj7-74jh-p5c4
event_id: brief-2026-12-10-circleci-mcp-dns-rebinding-ghsa-jwj7-74jh-p5c4
revision: 1
activity_at: "2026-12-10T00:38:47Z"
title: 'CircleCI MCP Server: DNS rebinding allows unauthorized MCP tool invocation (CVE-2026-95855)'
slug: 2026-12-circleci-mcp-dns-rebinding-ghsa-jwj7-74jh-p5c4
description: A DNS rebinding vulnerability in the CircleCI MCP Server allows remote attackers to invoke arbitrary MCP tools using a user's local Personal Access Token.
date: "2026-12-10T00:38:47Z"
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
  verdict: pass
cpes:
  - cpe:2.3:a:circleci:mcp_server_circleci:*:*:*:*:*:*:*:*
vendors:
  - CircleCI
products:
  - mcp-server-circleci
product_versions:
  - product: mcp-server-circleci
    range: < 0.17.0
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: A malicious webpage could use a DNS rebinding attack to bypass the browser-to-localhost boundary and reach a user's local MCP server endpoint
    confidence_band: high
cves:
  - id: CVE-2026-95855
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-jwj7-74jh-p5c4
  - https://cveawg.mitre.org/api/cve/CVE-2026-95855
action_plan:
  priority: elevated
  immediate_actions:
    - action: Upgrade npm/@circleci/mcp-server-circleci to 0.17.0 or later on all developer machines where it is deployed.
      owner: Developer productivity team
      due: Immediately
    - action: Deploy identified configuration workarounds (REQUIRE_REQUEST_TOKEN=true) for environments unable to patch.
      owner: Security Engineering
      due: Within 24 hours
  hunt_leads:
    - lead: Monitor local webserver access logs for requests originating from external/untrusted domains targeting localhost ports used by the MCP server.
      technique_id: T1190
      data_needed:
        - webserver access logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The local HTTP transport does not validate Host and Origin headers, allowing a malicious webpage to use DNS rebinding to reach a victim local MCP endpoint
  mitigation_plan:
    - priority: immediate
      action: Upgrade npm/@circleci/mcp-server-circleci to 0.17.0.
      owner: Security Engineering
      addresses: CVE-2026-95855
      evidence: 'Fixed in PR #171 (merged June 29, commit e10e4a8), which added Host/Origin header validation'
---

## Overview

The CircleCI MCP Server (npm/@circleci/mcp-server-circleci) prior to version 0.17.0 fails to validate Host and Origin headers for its local HTTP transport. This omission allows an attacker to bypass the browser-to-localhost security boundary via a DNS rebinding attack. By convincing a victim to visit a malicious webpage, an attacker can communicate with the local MCP server endpoint and invoke tools using the server-held CircleCI Personal Access Token (PAT) without the user's consent.

## Impact

Successful exploitation allows an attacker to perform actions with the permissions of the victim's CircleCI PAT. Observed capabilities include running pipelines, rerunning workflows, and initiating rollbacks.

## Recommendation

1. Upgrade npm/@circleci/mcp-server-circleci to version 0.17.0 or later.
2. If upgrading immediately is not possible, set the environment variable REQUIRE_REQUEST_TOKEN=true and restrict MCP_ALLOWED_HOSTS and MCP_ALLOWED_ORIGINS to minimize the attack surface.
