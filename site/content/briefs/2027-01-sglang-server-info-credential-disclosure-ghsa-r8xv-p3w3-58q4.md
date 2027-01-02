---
brief_id: brief-2027-01-02-sglang-server-info-credential-disclosure-ghsa-r8xv-p3w3-58q4
event_id: brief-2027-01-02-sglang-server-info-credential-disclosure-ghsa-r8xv-p3w3-58q4
revision: 2
activity_at: "2027-01-02T16:05:16Z"
revision_history:
  - revision: 2
    at: "2027-01-02T18:44:04Z"
    checksum: sha256:c01a6afd045c16a347fa88faf93c0cf74975604187d9ab7cedbbe64d1250aa60
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'SGLang: Information disclosure of configured API keys in server info endpoints (CVE-2026-15977)'
slug: 2027-01-sglang-server-info-credential-disclosure-ghsa-r8xv-p3w3-58q4
description: SGLang before version 1.0.0 contains an information disclosure vulnerability in the /server_info and /get_server_info endpoints that returns sensitive configuration values, including API keys and SSL key-file passwords.
date: "2027-01-02T16:05:16Z"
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
  - cpe:2.3:a:sglang:sglang:*:*:*:*:*:*:*:*
tags:
  - credential-disclosure
  - information-disclosure
  - sglang
  - cve-2026-15977
vendors:
  - SGLang
products:
  - sglang
product_versions:
  - product: sglang
    range: '>= 0.5.8, < 1.0.0'
cves:
  - id: CVE-2026-105245
    epss: 0.00204
    kev_status: "false"
  - id: CVE-2026-15977
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-r8xv-p3w3-58q4
  - https://cveawg.mitre.org/api/cve/CVE-2026-15977
action_plan:
  priority: immediate_escalation
  mitigation_plan:
    - priority: immediate
      action: Upgrade pip/sglang to version 1.0.0 or later
      addresses: CVE-2026-15977
      evidence: 1.0.0 is the first release to redact these credentials from server-info responses (#48518).
    - priority: immediate
      action: Block /server_info and /get_server_info at a reverse proxy
      addresses: CVE-2026-15977
      evidence: Block /server_info and /get_server_info at a reverse proxy.
---

## Overview

SGLang versions 0.5.8 up to 1.0.0 contain a credential leakage vulnerability in the `/server_info` and deprecated `/get_server_info` endpoints (tracked as CVE-2026-15977 and CVE-2026-105245). These endpoints return sensitive configuration values, including API keys and, when configured, the SSL key-file password. Starting from version 0.5.20, the server info response also includes the original launch command, which could contain these credentials. Depending on the server configuration, clients could obtain credentials granting additional privileges.

## Impact

Disclosure of an admin key could give a client control over weight updates, LoRA loading, profiling, and logging operations within the SGLang deployment.

## Recommendation

- Upgrade pip/sglang to version 1.0.0 or later to ensure sensitive configuration values are redacted from server info responses.
- Block access to `/server_info` and `/get_server_info` at a reverse proxy.
- Restrict the native gRPC port (`--grpc-port` or `SGLANG_GRPC_PORT`) to trusted clients, as blocking the HTTP routes alone does not cover `GetServerInfo`.
- Rotate API keys and passwords that may have been exposed.
