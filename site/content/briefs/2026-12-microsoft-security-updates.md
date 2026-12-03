---
brief_id: brief-2026-12-microsoft-security-updates
event_id: brief-2026-12-microsoft-security-updates
revision: 2
activity_at: "2026-12-03T18:26:40Z"
revision_history:
  - revision: 2
    at: "2026-12-03T18:26:40Z"
    checksum: sha256:d343f28109d0d04a167409e5fb858e691491bc50a440493319afd77c7d1a819d
    summary: added CVE-2026-106473
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-106473
title: Microsoft Security Updates - December 2026
slug: 2026-12-microsoft-security-updates
description: Roundup of Microsoft security advisories published in December 2026.
date: "2026-12-01T09:46:13Z"
lastmod: "2026-12-03T18:23:59Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:microsoft:mono:*:*:*:*:*:*:*:*
tags:
  - roundup
vendors:
  - Microsoft
cve_verification:
  CVE-2023-35373:
    status: verified
    source: nvd
    checked_at: 2026-12-03T18:23:59.045247772Z
  CVE-2026-106473:
    status: verified
    source: nvd
    checked_at: 2026-12-03T18:23:59.289552667Z
cves:
  - id: CVE-2023-35373
    product: Mono
    cvss: 5.3
    epss: 0.00805
    kev_status: "false"
  - id: CVE-2026-106473
    cvss: 7.7
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-106473
updates:
  - at: "2026-12-01T09:46:13Z"
    level: L1
    summary: posted roundup
    sources:
      - msrc
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-35373
  - at: "2026-12-03T18:23:59Z"
    level: L2
    summary: added CVE-2026-106473
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-106473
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
