---
brief_id: brief-2026-12-google-security-updates
event_id: brief-2026-12-google-security-updates
revision: 1
activity_at: "2026-12-01T21:42:38Z"
title: Google Security Updates - December 2026
slug: 2026-12-google-security-updates
description: Roundup of Google security advisories published in December 2026.
date: "2026-12-01T21:42:38Z"
lastmod: "2026-12-01T21:42:38Z"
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
  - Google
cves:
  - id: CVE-2026-28592
    product: Android
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-28592
updates:
  - at: "2026-12-01T21:42:38Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-28592
---

## Overview

This roundup covers 1 Google security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect Android.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-28592](#cve-2026-28592) | Android |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-28592) (authoritative) |


## Recommendation

Review affected products and apply Google's December 2026 security updates.

## CVE-2026-28592

CVE-2026-28592 is a privilege escalation vulnerability in the Android Framework, specifically within the UriGrantsManagerService.java component. The vulnerability arises from a confused deputy issue in the checkGrantUriPermissionUnlocked method, which can be exploited locally without user interaction or additional execution privileges to escalate privileges on the device.

Affected products:
- Android

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-28592
