---
brief_id: brief-2027-01-microsoft-security-updates
event_id: brief-2027-01-microsoft-security-updates
revision: 1
activity_at: "2027-01-02T05:58:23Z"
title: Microsoft Security Updates - January 2027
slug: 2027-01-microsoft-security-updates
description: Roundup of Microsoft security advisories published in January 2027.
date: "2027-01-02T05:58:23Z"
lastmod: "2027-01-02T05:58:23Z"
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
  - id: CVE-2026-81956
    product: 365 Apps
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-81956
updates:
  - at: "2027-01-02T05:58:23Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-81956
---

## Overview

This roundup covers 1 Microsoft security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect 365 Apps.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-81956](#cve-2026-81956) | 365 Apps |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-81956) (authoritative) |


## Recommendation

Review affected products and apply Microsoft's January 2027 security updates.

## CVE-2026-81956

An out-of-bounds read vulnerability in Microsoft Office Excel allows an unauthorized attacker to achieve local code execution, typically triggered when a user opens a specially crafted malicious file.

Affected products:
- 365 Apps
- Excel
- Office
- Office Online Server

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-81956
