---
brief_id: brief-2026-12-atlassian-security-updates
event_id: brief-2026-12-atlassian-security-updates
revision: 1
activity_at: "2026-12-16T05:47:05Z"
title: Atlassian Security Updates - December 2026
slug: 2026-12-atlassian-security-updates
description: Roundup of Atlassian security advisories published in December 2026.
date: "2026-12-16T05:47:05Z"
lastmod: "2026-12-16T05:47:05Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
tags:
  - roundup
vendors:
  - Atlassian
cves:
  - id: CVE-2026-152979
    product: mcp-atlassian (>= 0.22.0, < 0.23.1)
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-152979
updates:
  - at: "2026-12-16T05:47:05Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-152979
---

## Overview

This roundup covers 1 Atlassian security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect mcp-atlassian.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-152979](#cve-2026-152979) | mcp-atlassian (>= 0.22.0, < 0.23.1) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-152979) (authoritative) |


## Recommendation

Review affected products and apply Atlassian's December 2026 security updates.

## CVE-2026-152979

An authentication bypass vulnerability exists in mcp-atlassian versions 0.22.0 through 0.23.0 due to improper path matching in UserTokenMiddleware for SSE transport. When the ALLOW_GLOBAL_CRED_FALLBACK configuration is enabled, unauthenticated attackers can interact with Jira and Confluence tools, including reading, creating, or deleting content using the credentials associated with the operator's session.

Affected products:
- mcp-atlassian (>= 0.22.0, < 0.23.1)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-152979
