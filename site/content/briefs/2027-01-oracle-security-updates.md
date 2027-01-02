---
brief_id: brief-2027-01-oracle-security-updates
event_id: brief-2027-01-oracle-security-updates
revision: 3
activity_at: "2027-01-02T03:23:11Z"
revision_history:
  - revision: 2
    at: "2027-01-02T03:18:37Z"
    checksum: sha256:b290e490b889c02a4a7747e68e769ebee536395f24ac11bdddee9e5cfbae1f0d
    summary: added CVE-2026-101645
    changed_fields:
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-101645
  - revision: 3
    at: "2027-01-02T03:23:11Z"
    checksum: sha256:fbf8baec876c90a49f3785353977140cf6205c49cc4c65e5b8e20f0dda45341d
    summary: added CVE-2026-101645
    changed_fields:
      - content
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-101645
title: Oracle Security Updates - January 2027
slug: 2027-01-oracle-security-updates
description: Roundup of Oracle security advisories published in January 2027.
date: "2027-01-02T02:57:03Z"
lastmod: "2027-01-02T03:17:32Z"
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
  - Oracle
cve_verification:
  CVE-2026-101645:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:32.468899218Z
  CVE-2026-127580:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T03:17:32.648071015Z
cves:
  - id: CVE-2026-127580
    product: Hospitality OPERA 5 Property Services (5.6.27.0 - 5.6.27.9, 5.6.28.0 - 5.6.28.3)
    kev_status: "false"
  - id: CVE-2026-101645
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-101645
updates:
  - at: "2027-01-02T02:57:03Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-127580
  - at: "2027-01-02T03:17:32Z"
    level: L2
    summary: added CVE-2026-101645
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-101645
---

## Overview

This roundup covers 2 Oracle security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect Hospitality OPERA 5 Property Services.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-127580](#cve-2026-127580) | Hospitality OPERA 5 Property Services (5.6.27.0 - 5.6.27.9, 5.6.28.0 - 5.6.28.3) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-127580) (authoritative) |
| [CVE-2026-101645](#cve-2026-101645) | n/a |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-101645) (authoritative) |


## Recommendation

Review affected products and apply Oracle's January 2027 security updates.

## CVE-2026-127580

An unauthenticated network attacker can compromise Oracle Hospitality OPERA 5 Property Services versions 5.6.27.0 through 5.6.27.9 and 5.6.28.0 through 5.6.28.3 via HTTP, requiring user interaction, to achieve unauthorized creation, deletion, modification, or access to critical data.

Affected products:
- Hospitality OPERA 5 Property Services (5.6.27.0 - 5.6.27.9, 5.6.28.0 - 5.6.28.3)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-127580

## CVE-2026-101645

A vulnerability in the Oracle iSetup product of Oracle E-Business Suite (component: General Ledger Update Transform, Reports), specifically affecting versions 12.2.3 through 12.2.15, allows a low-privileged attacker with network access via HTTP to compromise the system and achieve a full takeover.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-101645
