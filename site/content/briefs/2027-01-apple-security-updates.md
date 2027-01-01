---
brief_id: brief-2027-01-apple-security-updates
event_id: brief-2027-01-apple-security-updates
revision: 1
activity_at: "2027-01-01T00:15:04Z"
title: Apple Security Updates - January 2027
slug: 2027-01-apple-security-updates
description: Roundup of Apple security advisories published in January 2027.
date: "2027-01-01T00:15:04Z"
lastmod: "2027-01-01T00:15:04Z"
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
  - Apple
cves:
  - id: CVE-2026-132369
    product: HomeView Software (< 27.3)
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-132369
updates:
  - at: "2027-01-01T00:15:04Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-132369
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
