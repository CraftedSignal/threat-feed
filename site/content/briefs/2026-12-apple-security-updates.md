---
brief_id: brief-2026-12-apple-security-updates
event_id: brief-2026-12-apple-security-updates
revision: 1
activity_at: "2026-12-02T20:32:07Z"
title: Apple Security Updates - December 2026
slug: 2026-12-apple-security-updates
description: Roundup of Apple security advisories published in December 2026.
date: "2026-12-02T20:32:07Z"
lastmod: "2026-12-02T20:32:07Z"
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
  - id: CVE-2026-113954
    product: iOS
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-113954
updates:
  - at: "2026-12-02T20:32:07Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113954
---

## Overview

This roundup covers 1 Apple security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect iOS.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-113954](#cve-2026-113954) | iOS |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-113954) (authoritative) |


## Recommendation

Review affected products and apply Apple's December 2026 security updates.

## CVE-2026-113954

Apple has released security updates for iOS and iPadOS 27.2 addressing multiple vulnerabilities including memory corruption (out-of-bounds read/write), use-after-free, authentication bypass, and authorization issues. These vulnerabilities range from application crashes and denial-of-service to privilege escalation and unauthorized access to sensitive user data or kernel memory. Most issues affect various system components such as AVEVideoEncoder, AppleAVD, Apple Neural Engine, and Accounts management.

Affected products:
- iOS
- iPadOS

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-113954
