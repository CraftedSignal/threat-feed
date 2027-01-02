---
brief_id: brief-2027-01-adobe-security-updates
event_id: brief-2027-01-adobe-security-updates
revision: 1
activity_at: "2027-01-02T06:51:04Z"
title: Adobe Security Updates - January 2027
slug: 2027-01-adobe-security-updates
description: Roundup of Adobe security advisories published in January 2027.
date: "2027-01-02T06:51:04Z"
lastmod: "2027-01-02T06:51:04Z"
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
  - Adobe
cves:
  - id: CVE-2026-121277
    product: Acrobat for Edge
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-121277
updates:
  - at: "2027-01-02T06:51:04Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-121277
---

## Overview

This roundup covers 1 Adobe security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect Acrobat for Edge.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-121277](#cve-2026-121277) | Acrobat for Edge |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-121277) (authoritative) |


## Recommendation

Review affected products and apply Adobe's January 2027 security updates.

## CVE-2026-121277

Acrobat for Edge contains a use-after-free vulnerability that allows arbitrary code execution in the context of the current user when a victim opens a malicious file, requiring user interaction.

Affected products:
- Acrobat for Edge

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-121277
