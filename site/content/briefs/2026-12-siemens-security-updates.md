---
brief_id: brief-2026-12-siemens-security-updates
event_id: brief-2026-12-siemens-security-updates
revision: 1
activity_at: "2026-12-08T14:05:23Z"
title: Siemens Security Updates - December 2026
slug: 2026-12-siemens-security-updates
description: Roundup of Siemens security advisories published in December 2026.
date: "2026-12-08T14:05:23Z"
lastmod: "2026-12-08T14:05:43Z"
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
  - Siemens
cve_verification:
  CVE-2026-33859:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:43.400209556Z
  CVE-2026-33860:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:43.669385081Z
  CVE-2026-101197:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:25.844957753Z
  CVE-2026-101198:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:32.141889996Z
  CVE-2026-103862:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:32.388210911Z
  CVE-2026-121879:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:29.19490247Z
  CVE-2026-136162:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:43.052287533Z
cves:
  - id: CVE-2026-121879
    product: SICAM FCM Configurator (All versions)
    cvss: 9.8
    kev_status: "false"
  - id: CVE-2026-101197
    product: SCALANCE LPE9403 (All versions)
    cvss: 7.1
    kev_status: "false"
  - id: CVE-2026-103862
    product: Polarion (< V2506.2610)
    cvss: 8.8
    kev_status: "false"
  - id: CVE-2026-136162
    cvss: 7.5
    kev_status: "false"
  - id: CVE-2026-33859
    kev_status: unknown
  - id: CVE-2026-33860
    kev_status: unknown
  - id: CVE-2026-101198
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-136162
updates:
  - at: "2026-12-08T14:05:23Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-121879
  - at: "2026-12-08T14:05:29Z"
    level: L2
    summary: added CVE-2026-101197, CVE-2026-103862, CVE-2026-136162
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-101197
      - https://nvd.nist.gov/vuln/detail/CVE-2026-103862
      - https://nvd.nist.gov/vuln/detail/CVE-2026-136162
---

## Overview

This roundup covers 3 Siemens security vulnerabilities. CVSS base scores range from 7.1 to 9.8. None are reported as actively exploited at the time of release. The issues affect Polarion, SCALANCE LPE9403, SICAM FCM Configurator.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-121879](#cve-2026-121879) | SICAM FCM Configurator (All versions) | Critical | 9.8 |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-121879) (authoritative) |
| [CVE-2026-101197](#cve-2026-101197) | SCALANCE LPE9403 (All versions) | High | 7.1 |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-101197) (authoritative) |
| [CVE-2026-103862](#cve-2026-103862) | Polarion (< V2506.2610) | High | 8.8 |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-103862) (authoritative) |


## Recommendation

Review affected products and apply Siemens's December 2026 security updates.

## CVE-2026-121879

SICAM FCM Configurator is vulnerable to a directory path traversal issue (CWE-23) that allows an unauthenticated remote attacker to overwrite arbitrary local files. Successful exploitation can lead to arbitrary code execution on the host running the configurator. No patch is currently available; users are advised to implement network-level protections such as firewalls and segmentation.

Affected products:
- SICAM FCM Configurator (All versions)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-121879

## CVE-2026-101197

Siemens SCALANCE LPE9403 and LPE9423 edge computing devices contain memory corruption vulnerabilities, including an out-of-bounds write (CVE-2026-101197) and an integer underflow (CVE-2026-101198). These vulnerabilities allow an unauthenticated attacker with adjacent network access to trigger a denial-of-service condition. Siemens recommends configuring DCP to read-only mode to mitigate potential exploitation of the affected DCP functionality.

Affected products:
- SCALANCE LPE9403 (All versions)
- SCALANCE LPE9423 (All versions)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-101197

## CVE-2026-103862

Siemens Polarion is affected by multiple vulnerabilities, including path traversal, SSRF, and resource exhaustion. Notably, CVE-2026-103862 allows an authenticated low-privileged user to achieve RCE by uploading arbitrary content to a web-accessible directory. Other issues include SSRF (CVE-2026-33860), which also permits code execution, and a DoS vulnerability (CVE-2026-33859) affecting ZooKeeper components. Users should update to the patched versions as specified in the Siemens security advisory.

Affected products:
- Polarion (< V2506.2610)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-103862
