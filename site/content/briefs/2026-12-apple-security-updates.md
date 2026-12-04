---
brief_id: brief-2026-12-apple-security-updates
event_id: brief-2026-12-apple-security-updates
revision: 5
activity_at: "2026-12-04T16:43:14Z"
revision_history:
  - revision: 2
    at: "2026-12-03T18:26:40Z"
    checksum: sha256:428d2624ddcbb9a3fa404f125500156e8687f8e25ac7028a5fe0792d01e83b70
    summary: added CVE-2026-112465 +3
    changed_fields:
      - content
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-112465
      - https://nvd.nist.gov/vuln/detail/CVE-2026-112603
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113953
      - https://nvd.nist.gov/vuln/detail/CVE-2026-114025
  - revision: 3
    at: "2026-12-03T18:34:18Z"
    checksum: sha256:493572b0f23df9ae40b0e1549403c617b49df931cb91a39f2d85a34482e0cbf4
    summary: added CVE-2026-112465 +3
    changed_fields:
      - content
      - cves
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-112465
      - https://nvd.nist.gov/vuln/detail/CVE-2026-112603
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113953
      - https://nvd.nist.gov/vuln/detail/CVE-2026-114025
  - revision: 4
    at: "2026-12-04T16:34:17Z"
    checksum: sha256:2b2623801d61838292efedc320d56ec807b076c9efa6fe18c148703ef85d1839
    summary: added CVE-2026-113969, CVE-2026-113970
    changed_fields:
      - content
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113969
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113970
  - revision: 5
    at: "2026-12-04T16:43:14Z"
    checksum: sha256:be4ce04a09f5a264e3f4b944830a754081ffb9534d9aa282c2ba31d0ab79cc7a
    summary: added CVE-2026-113969, CVE-2026-113970
    changed_fields:
      - content
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113969
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113970
title: Apple Security Updates - December 2026
slug: 2026-12-apple-security-updates
description: Roundup of Apple security advisories published in December 2026.
date: "2026-12-02T20:32:07Z"
lastmod: "2026-12-04T16:32:25Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:apple:xcode:*:*:*:*:*:*:*:*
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
  CVE-2026-112465:
    status: verified
    source: nvd
    checked_at: 2026-12-03T18:25:38.365723891Z
  CVE-2026-112603:
    status: verified
    source: nvd
    checked_at: 2026-12-03T18:25:40.016353999Z
  CVE-2026-113953:
    status: verified
    source: nvd
    checked_at: 2026-12-03T18:25:43.926969756Z
  CVE-2026-113954:
    status: verified
    source: nvd
    checked_at: 2026-12-03T18:25:38.612732886Z
  CVE-2026-113969:
    status: verified
    source: nvd
    checked_at: 2026-12-04T16:32:20.202882176Z
  CVE-2026-113970:
    status: verified
    source: nvd
    checked_at: 2026-12-04T16:32:25.256976581Z
  CVE-2026-114025:
    status: verified
    source: cve_program
    checked_at: 2026-12-03T18:25:48.08246019Z
cves:
  - id: CVE-2026-113954
    product: iOS
    cvss: 7.8
    epss: 0.00268
    kev_status: "false"
  - id: CVE-2026-112465
    product: iPadOS (< 27.2)
    cvss: 7.5
    epss: 0.00637
    kev_status: "false"
  - id: CVE-2026-112603
    product: Xcode (< 27.2)
    cvss: 7.8
    epss: 0.00282
    kev_status: "false"
  - id: CVE-2026-113953
    product: iOS (< 27.2)
    cvss: 7.8
    epss: 0.00272
    kev_status: "false"
  - id: CVE-2026-114025
    product: iPadOS (< 26.7.2, < 27.2)
    kev_status: "false"
  - id: CVE-2026-113969
    product: HomeView Software (< 27.2)
    cvss: 7.5
    epss: 0.00951
    kev_status: "false"
  - id: CVE-2026-113970
    cvss: 8.8
    epss: 0.00589
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-113970
updates:
  - at: "2026-12-03T18:25:40Z"
    level: L2
    summary: added CVE-2026-112603, CVE-2026-113953, CVE-2026-114025
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-112603
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113953
      - https://nvd.nist.gov/vuln/detail/CVE-2026-114025
  - at: "2026-12-04T16:32:20Z"
    level: L2
    summary: added CVE-2026-113969, CVE-2026-113970
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113969
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113970
---

## Overview

This roundup covers 7 Apple security vulnerabilities. CVSS base scores range from 7.5 to 8.8. None are reported as actively exploited at the time of release. The issues affect HomeView Software, Xcode, iOS, iPadOS.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-113954](#cve-2026-113954) | iOS | High | 7.8 | 0.27% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-113954) (authoritative) |
| [CVE-2026-112465](#cve-2026-112465) | iPadOS (< 27.2) | High | 7.5 | 0.64% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-112465) (authoritative) |
| [CVE-2026-112603](#cve-2026-112603) | Xcode (< 27.2) | High | 7.8 | 0.28% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-112603) (authoritative) |
| [CVE-2026-113953](#cve-2026-113953) | iOS (< 27.2) | High | 7.8 | 0.27% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-113953) (authoritative) |
| [CVE-2026-114025](#cve-2026-114025) | iPadOS (< 26.7.2, < 27.2) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-114025) (authoritative) |
| [CVE-2026-113969](#cve-2026-113969) | HomeView Software (< 27.2) | High | 7.5 | 0.95% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-113969) (authoritative) |
| [CVE-2026-113970](#cve-2026-113970) | n/a | High | 8.8 | 0.59% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-113970) (authoritative) |


## By product

- **iOS**: [CVE-2026-113954](#cve-2026-113954), [CVE-2026-113953](#cve-2026-113953)
- **iPadOS**: [CVE-2026-112465](#cve-2026-112465), [CVE-2026-114025](#cve-2026-114025)

## Recommendation

Review affected products and apply Apple's December 2026 security updates.

## CVE-2026-113954

Apple has released security updates for iOS and iPadOS 27.2 addressing multiple vulnerabilities including memory corruption (out-of-bounds read/write), use-after-free, authentication bypass, and authorization issues. These vulnerabilities range from application crashes and denial-of-service to privilege escalation and unauthorized access to sensitive user data or kernel memory. Most issues affect various system components such as AVEVideoEncoder, AppleAVD, Apple Neural Engine, and Accounts management.

Affected products:
- iOS
- iPadOS

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-113954

## CVE-2026-112465

CVE-2026-112465 is an out-of-bounds read vulnerability in Apple's kernel, addressed by improved bounds checking. A malicious application can leverage this flaw to cause unexpected system termination or read sensitive kernel memory.

Affected products:
- iPadOS (< 27.2)
- iPhone OS (< 27.2)
- macOS (< 27.2)
- tvOS (< 27.2)
- visionOS (< 27.2)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-112465

## CVE-2026-112603

CVE-2026-112603 is a logic vulnerability in Apple Xcode prior to version 27.2 that allows a local application to achieve root privileges due to insufficient validation checks within the Instruments component. This vulnerability is specific to macOS Tahoe 26.6 and later environments.

Affected products:
- Xcode (< 27.2)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-112603

## CVE-2026-113953

Apple has addressed an integer overflow vulnerability in the processing of USD files across multiple operating systems. A maliciously crafted USD file can trigger this vulnerability, resulting in unexpected application termination (Denial of Service).

Affected products:
- iOS (< 27.2)
- iPadOS (< 27.2)
- macOS Golden Gate (< 27.2)
- macOS Sequoia (< 15.8.2)
- macOS Tahoe (< 26.7.2)
- tvOS (< 27.2)
- visionOS (< 27.2)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-113953

## CVE-2026-114025

CVE-2026-114025 is an out-of-bounds write vulnerability in multiple Apple operating systems caused by improper input validation. An attacker can leverage this flaw to trigger application crashes (denial of service) or potentially achieve arbitrary code execution on the affected device.

Affected products:
- iPadOS (< 26.7.2, < 27.2)
- iPhone OS (< 26.7.2, < 27.2)
- macOS (< 27.2, < 15.8.2, < 26.7.2)
- tvOS (< 27.2)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-114025

## CVE-2026-113969

A logic vulnerability in Apple's AirPlay implementation allows an attacker on the same local network to bypass rate limiting for pairing code attempts. This could potentially facilitate brute-force attacks against AirPlay authentication mechanisms.

Affected products:
- HomeView Software (< 27.2)
- iOS (< 18.7.12, < 26.7.3, < 27.2.1)
- iPadOS (< 18.7.12, < 26.7.3, < 27.2.1)
- macOS (< 27.2.1, < 15.8.3, < 26.7.3)
- tvOS (< 27.2.1)
- visionOS (< 27.2.1)
- watchOS (< 26.6.1, < 27.2.1)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-113969

## CVE-2026-113970

A use-after-free vulnerability in various Apple software products allows a local attacker within Bluetooth range to corrupt process memory. This could potentially lead to arbitrary code execution or system instability. Users should update to the patched versions specified by Apple to mitigate this risk.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-113970
