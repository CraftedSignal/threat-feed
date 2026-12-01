---
brief_id: brief-2026-12-google-security-updates
event_id: brief-2026-12-google-security-updates
revision: 2
activity_at: "2026-12-01T23:41:05Z"
revision_history:
  - revision: 2
    at: "2026-12-01T23:41:05Z"
    checksum: sha256:f67734b7a272994402fb7b39db1dcf54c3796a4700583df40996425d2408ddbf
    summary: added CVE-2026-49936
    changed_fields:
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-49936
title: Google Security Updates - December 2026
slug: 2026-12-google-security-updates
description: Roundup of Google security advisories published in December 2026.
date: "2026-12-01T21:42:38Z"
lastmod: "2026-12-01T23:40:50Z"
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
cve_verification:
  CVE-2026-28592:
    status: verified
    source: nvd
    checked_at: 2026-12-01T23:40:49.465556129Z
  CVE-2026-49936:
    status: verified
    source: nvd
    checked_at: 2026-12-01T23:40:50.056055987Z
cves:
  - id: CVE-2026-28592
    product: Android
    cvss: 8.4
    kev_status: "false"
  - id: CVE-2026-49936
    cvss: 7.5
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-49936
updates:
  - at: "2026-12-01T21:42:38Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-28592
  - at: "2026-12-01T23:40:50Z"
    level: L2
    summary: added CVE-2026-49936
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-49936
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
