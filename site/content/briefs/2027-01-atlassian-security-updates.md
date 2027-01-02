---
brief_id: brief-2027-01-atlassian-security-updates
event_id: brief-2027-01-atlassian-security-updates
revision: 1
activity_at: "2027-01-02T06:58:14Z"
title: Atlassian Security Updates - January 2027
slug: 2027-01-atlassian-security-updates
description: Roundup of Atlassian security advisories published in January 2027.
date: "2027-01-02T06:58:14Z"
lastmod: "2027-01-02T06:58:14Z"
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
  - id: CVE-2026-152946
    product: mcp-atlassian (< 0.24.5)
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-152946
updates:
  - at: "2027-01-02T06:58:14Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-152946
---

## Overview

This roundup covers 1 Atlassian security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect mcp-atlassian.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-152946](#cve-2026-152946) | mcp-atlassian (< 0.24.5) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-152946) (authoritative) |


## Recommendation

Review affected products and apply Atlassian's January 2027 security updates.

## CVE-2026-152946

mcp-atlassian before 0.24.5 contains a DNS rebinding vulnerability that allows malicious web pages to use operator Atlassian credentials due to skipped Host and Origin header checks in HTTP transports.

Affected products:
- mcp-atlassian (< 0.24.5)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-152946
