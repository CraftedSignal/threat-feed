---
brief_id: brief-2026-12-microsoft-security-updates
event_id: brief-2026-12-microsoft-security-updates
revision: 1
activity_at: "2026-12-01T09:46:13Z"
title: Microsoft Security Updates - December 2026
slug: 2026-12-microsoft-security-updates
description: Roundup of Microsoft security advisories published in December 2026.
date: "2026-12-01T09:46:13Z"
lastmod: "2026-12-01T09:46:13Z"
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
  - Microsoft
cves:
  - id: CVE-2023-35373
    product: Mono
    kev_status: unknown
references:
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-35373
updates:
  - at: "2026-12-01T09:46:13Z"
    level: L1
    summary: posted roundup
    sources:
      - msrc
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-35373
---

## Overview

This roundup covers 1 Microsoft security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect Mono.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2023-35373](#cve-2023-35373) | Mono |  |  |  | no | [MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-35373) (authoritative) |


## Recommendation

Review affected products and apply Microsoft's December 2026 security updates.

## CVE-2023-35373

CVE-2023-35373 describes a spoofing vulnerability in Microsoft's implementation of Mono related to Authenticode signature validation. An attacker could exploit this issue to bypass security features that rely on the integrity of Authenticode signatures.

Affected products:
- Mono

Source: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-35373
