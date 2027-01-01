---
brief_id: brief-2027-01-apple-security-updates
event_id: brief-2027-01-apple-security-updates
revision: 2
activity_at: "2027-01-01T01:43:13Z"
revision_history:
  - revision: 2
    at: "2027-01-01T01:43:13Z"
    checksum: sha256:1f9838fee61c9c1c50509e511c2d543d6ea389a62f77c2540f258056d6a5fdf4
    summary: added CVE-2026-145427
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-145427
title: Apple Security Updates - January 2027
slug: 2027-01-apple-security-updates
description: Roundup of Apple security advisories published in January 2027.
date: "2027-01-01T00:15:04Z"
lastmod: "2027-01-01T01:42:12Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:o:apple:homeview_software:*:*:*:*:*:*:*:*
  - cpe:2.3:o:apple:ipados:*:*:*:*:*:*:*:*
  - cpe:2.3:o:apple:iphone_os:*:*:*:*:*:*:*:*
  - cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*
  - cpe:2.3:o:apple:tvos:*:*:*:*:*:*:*:*
  - cpe:2.3:o:apple:visionos:*:*:*:*:*:*:*:*
  - cpe:2.3:o:apple:watchos:*:*:*:*:*:*:*:*
tags:
  - roundup
vendors:
  - Apple
cve_verification:
  CVE-2026-132369:
    status: verified
    source: nvd
    checked_at: 2027-01-01T01:42:11.683280973Z
  CVE-2026-145427:
    status: verified
    source: nvd
    checked_at: 2027-01-01T01:42:12.315668132Z
cves:
  - id: CVE-2026-132369
    product: HomeView Software (< 27.3)
    cvss: 7.8
    epss: 0.00175
    kev_status: "false"
  - id: CVE-2026-145427
    cvss: 8.8
    epss: 0.0063
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-145427
updates:
  - at: "2027-01-01T00:15:04Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-132369
  - at: "2027-01-01T01:42:12Z"
    level: L2
    summary: added CVE-2026-145427
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-145427
---

## Overview

This roundup covers 1 Apple security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect HomeView Software.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-132369](#cve-2026-132369) | HomeView Software (< 27.3) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-132369) (authoritative) |


## Recommendation

Review affected products and apply Apple's January 2027 security updates.

## CVE-2026-132369

A logic issue exists in HomeView Software and multiple Apple operating systems that allows an application to perform unauthorized actions and gain elevated privileges. This vulnerability is addressed by improving input and state validation checks in software versions 27.3 and later.

Affected products:
- HomeView Software (< 27.3)
- iOS (< 27.3)
- iPadOS (< 27.3)
- macOS Golden Gate (< 27.3)
- tvOS (< 27.3)
- visionOS (< 27.3)
- watchOS (< 27.3)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-132369
