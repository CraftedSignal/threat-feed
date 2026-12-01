---
brief_id: brief-2026-12-adobe-security-updates
event_id: brief-2026-12-adobe-security-updates
revision: 1
activity_at: "2026-12-01T19:27:09Z"
title: Adobe Security Updates - December 2026
slug: 2026-12-adobe-security-updates
description: Roundup of Adobe security advisories published in December 2026.
date: "2026-12-01T19:27:09Z"
lastmod: "2026-12-01T19:27:11Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:adobe:connect:*:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.10.e:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.10:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.11.g:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.11.h:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.11:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.12:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.9:*:*:*:*:-:*:*
tags:
  - roundup
vendors:
  - Adobe
cve_verification:
  CVE-2026-121900:
    status: verified
    source: nvd
    checked_at: 2026-12-01T19:27:11.419685858Z
  CVE-2026-121913:
    status: verified
    source: nvd
    checked_at: 2026-12-01T19:27:11.732798152Z
cves:
  - id: CVE-2026-121900
    product: Connect
    cvss: 8.3
    epss: 0.00939
    kev_status: "false"
  - id: CVE-2026-121913
    cvss: 8.8
    epss: 0.00866
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-121913
updates:
  - at: "2026-12-01T19:27:09Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-121900
  - at: "2026-12-01T19:27:11Z"
    level: L2
    summary: added CVE-2026-121913
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-121913
---

## Overview

This roundup covers 1 Adobe security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect Connect.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-121900](#cve-2026-121900) | Connect |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-121900) (authoritative) |


## Recommendation

Review affected products and apply Adobe's December 2026 security updates.

## CVE-2026-121900

Adobe Connect is vulnerable to SQL injection, which could allow a low-privileged attacker to execute arbitrary SQL commands and potentially lead to arbitrary code execution in the context of the application user. This vulnerability does not require user interaction for exploitation.

Affected products:
- Connect

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-121900
