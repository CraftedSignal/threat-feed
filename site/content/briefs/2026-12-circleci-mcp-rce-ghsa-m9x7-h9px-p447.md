---
brief_id: brief-2026-12-10-circleci-mcp-rce-ghsa-m9x7-h9px-p447
event_id: brief-2026-12-10-circleci-mcp-rce-ghsa-m9x7-h9px-p447
revision: 2
activity_at: "2026-12-10T02:00:39Z"
revision_history:
  - revision: 2
    at: "2026-12-10T02:00:39Z"
    checksum: sha256:ba3862eeec1c81dc27b04e56e5e5c711cdb996b36635a3a41a0afdc1d16751b4
    summary: poc_available
    changed_fields:
      - cve_verification
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=DF363916-113A-5768-806C-70C68C33B4CD&utm_source=rss&utm_medium=rss
title: 'CircleCI MCP Server: Unauthenticated command injection in run_evaluation_tests (CVE-2026-95856)'
slug: 2026-12-circleci-mcp-rce-ghsa-m9x7-h9px-p447
description: The CircleCI MCP Server contains an unauthenticated command injection vulnerability in the run_evaluation_tests tool, allowing remote code execution within the CircleCI runner environment.
date: "2026-12-10T00:38:40Z"
lastmod: "2026-12-10T01:59:47Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:circleci:mcp_server_circleci:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=DF363916-113A-5768-806C-70C68C33B4CD&utm_source=rss&utm_medium=rss
vendors:
  - CircleCI
products:
  - mcp-server-circleci
product_versions:
  - product: mcp-server-circleci
    range: < 0.16.1
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: In the documented Shared token (interim) remote deployment mode, the server requires no authentication, so the caller can be an unauthenticated network client.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.004
    subtechnique_name: Unix Shell
    evidence: The promptFiles[].fileName parameter is declared as an unconstrained string and is interpolated, unquoted, into shell commands inside that configuration.
    confidence_band: high
cve_verification:
  CVE-2026-95856:
    status: verified
    source: nvd
    checked_at: 2026-12-10T00:38:36.699875775Z
cves:
  - id: CVE-2026-95856
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-m9x7-h9px-p447
  - https://cveawg.mitre.org/api/cve/CVE-2026-95856
  - https://github.com/CircleCI-Public/mcp-server-circleci/pull/169
  - https://github.com/CircleCI-Public/mcp-server-circleci/commit/a06e26c09f1c77a72f38f3a97aeaa20fa26ef8c3
  - https://sploitus.com/exploit?id=DF363916-113A-5768-806C-70C68C33B4CD&utm_source=rss&utm_medium=rss
action_plan:
  priority: immediate_escalation
  immediate_actions:
    - action: Upgrade @circleci/mcp-server-circleci to 0.16.1 or later
      evidence: This issue is fixed in version 0.16.1.
    - action: Configure REQUIRE_REQUEST_TOKEN=true for all remote deployments
      evidence: 'For users unable to upgrade immediately: set REQUIRE_REQUEST_TOKEN=true in remote deployments.'
  hunt_leads:
    - lead: Identify instances of mcp-server-circleci deployed with REQUIRE_REQUEST_TOKEN=false or missing the environment variable.
      technique_id: T1190
      data_needed:
        - Deployment environment variables
        - Container configuration logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: In the documented shared-token remote deployments, affected versions require no authentication when REQUIRE_REQUEST_TOKEN is unset.
updates:
  - at: "2026-12-10T01:59:47Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=DF363916-113A-5768-806C-70C68C33B4CD&utm_source=rss&utm_medium=rss
---

## Overview

CircleCI MCP Server versions prior to 0.16.1 are vulnerable to remote code execution due to improper input validation in the run_evaluation_tests tool. An unconstrained promptFiles[].fileName parameter is interpolated without quoting into shell commands within a generated CircleCI pipeline configuration. In shared-token remote deployment modes where REQUIRE_REQUEST_TOKEN is unset, this vulnerability is reachable by unauthenticated network callers. Exploitation allows an attacker to execute arbitrary commands using the server's CIRCLE_TOKEN and access environment secrets, granting full control over the affected CI/CD project.

## Impact

Successful exploitation grants an attacker full control over the project's CI/CD pipeline, including the ability to trigger pipelines, rerun workflows, and initiate production rollbacks. Attackers can exfiltrate sensitive CI/CD environment secrets and tokens.

## Recommendation

* Upgrade @circleci/mcp-server-circleci to version 0.16.1 or later.
* For deployments unable to upgrade immediately, enforce authentication by setting REQUIRE_REQUEST_TOKEN=true.
* Audit existing shared-token remote deployments, as the fix introduces a breaking change requiring explicit configuration of REQUIRE_REQUEST_TOKEN=false if unauthenticated access is intentionally permitted.
