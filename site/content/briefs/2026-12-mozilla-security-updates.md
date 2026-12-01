---
brief_id: brief-2026-12-mozilla-security-updates
event_id: brief-2026-12-mozilla-security-updates
revision: 6
activity_at: "2026-12-01T22:32:53Z"
revision_history:
  - revision: 2
    at: "2026-12-01T19:32:23Z"
    checksum: sha256:26198c286fe953411eb3f1248e0562807dfb3c2e0afdcdc7363ad2154d2750c5
    summary: added CVE-2026-135573, CVE-2026-135609, CVE-2026-135613
    changed_fields:
      - content
      - cves
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135573
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135609
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135613
  - revision: 3
    at: "2026-12-01T22:00:11Z"
    checksum: sha256:88f9563ac203fc047b4c2cb4c2bf8207ac7cc92f83c92cb0ddd9e1464a4d23ba
    summary: added CVE-2026-135612
    changed_fields:
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135612
  - revision: 4
    at: "2026-12-01T22:18:20Z"
    checksum: sha256:cf7d2f2d4f0573d6fd32aa92b12940d58be0d3b60e48151fd13ae100ed0601f9
    summary: added CVE-2026-135612
    changed_fields:
      - content
      - cves
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135612
  - revision: 5
    at: "2026-12-01T22:30:22Z"
    checksum: sha256:59fee109483e2230fa930064bb7894d6128d0a70da33cddeb553b19defc4f46e
    summary: added CVE-2026-135599
    changed_fields:
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135599
  - revision: 6
    at: "2026-12-01T22:32:53Z"
    checksum: sha256:a09c32d7ad5a4122d59cf9abfdda52347a0f7672cbe7ac4b8db55f39b13c2e48
    summary: added CVE-2026-135599
    changed_fields:
      - content
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135599
title: Mozilla Security Updates - December 2026
slug: 2026-12-mozilla-security-updates
description: Roundup of Mozilla security advisories published in December 2026.
date: "2026-12-01T19:27:25Z"
lastmod: "2026-12-01T22:30:05Z"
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
  - Mozilla
cve_verification:
  CVE-2026-135564:
    status: verified
    source: nvd
    checked_at: 2026-12-01T19:27:27.088610365Z
  CVE-2026-135573:
    status: verified
    source: nvd
    checked_at: 2026-12-01T19:27:27.35627941Z
  CVE-2026-135599:
    status: verified
    source: nvd
    checked_at: 2026-12-01T22:30:04.862996287Z
  CVE-2026-135609:
    status: verified
    source: cve_program
    checked_at: 2026-12-01T19:27:28.790742934Z
  CVE-2026-135612:
    status: verified
    source: nvd
    checked_at: 2026-12-01T21:59:51.585674291Z
  CVE-2026-135613:
    status: verified
    source: cve_program
    checked_at: 2026-12-01T19:27:30.065714821Z
cves:
  - id: CVE-2026-135564
    product: Firefox (< 161)
    cvss: 8.8
    epss: 0.00198
    kev_status: "false"
  - id: CVE-2026-135573
    product: Firefox (< 161)
    cvss: 8.1
    epss: 0.00335
    kev_status: "false"
  - id: CVE-2026-135609
    product: Firefox (< 161)
    kev_status: "false"
  - id: CVE-2026-135613
    product: Firefox ESR (< 153.8)
    kev_status: "false"
  - id: CVE-2026-135612
    product: Firefox ESR (< 153.8)
    cvss: 8.8
    epss: 0.00306
    kev_status: "false"
  - id: CVE-2026-135599
    cvss: 9.6
    epss: 0.00306
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-135599
updates:
  - at: "2026-12-01T19:27:27Z"
    level: L2
    summary: added CVE-2026-135573, CVE-2026-135609, CVE-2026-135613
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135573
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135609
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135613
  - at: "2026-12-01T21:59:51Z"
    level: L2
    summary: added CVE-2026-135612
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135612
  - at: "2026-12-01T22:30:05Z"
    level: L2
    summary: added CVE-2026-135599
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-135599
---

## Overview

This roundup covers 6 Mozilla security vulnerabilities. CVSS base scores range from 8.1 to 9.6. None are reported as actively exploited at the time of release. The issues affect Firefox, Firefox ESR.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-135564](#cve-2026-135564) | Firefox (< 161) | High | 8.8 | 0.20% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-135564) (authoritative) |
| [CVE-2026-135573](#cve-2026-135573) | Firefox (< 161) | High | 8.1 | 0.34% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-135573) (authoritative) |
| [CVE-2026-135609](#cve-2026-135609) | Firefox (< 161) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-135609) (authoritative) |
| [CVE-2026-135613](#cve-2026-135613) | Firefox ESR (< 153.8) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-135613) (authoritative) |
| [CVE-2026-135612](#cve-2026-135612) | Firefox ESR (< 153.8) | High | 8.8 | 0.31% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-135612) (authoritative) |
| [CVE-2026-135599](#cve-2026-135599) | n/a | Critical | 9.6 | 0.31% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-135599) (authoritative) |


## By product

- **Firefox**: [CVE-2026-135564](#cve-2026-135564), [CVE-2026-135573](#cve-2026-135573), [CVE-2026-135609](#cve-2026-135609)
- **Firefox ESR**: [CVE-2026-135613](#cve-2026-135613), [CVE-2026-135612](#cve-2026-135612)

## Recommendation

Review affected products and apply Mozilla's December 2026 security updates.

## CVE-2026-135564

CVE-2026-135564 describes a mitigation bypass vulnerability within the Machine Learning: Frontend component of Firefox and Thunderbird, addressed in version 161.

Affected products:
- Firefox (< 161)
- Thunderbird (< 161)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-135564

## CVE-2026-135573

A mitigation bypass vulnerability exists in the DOM Security component of Mozilla Firefox and Thunderbird, potentially allowing attackers to circumvent security controls. The issue was addressed in Firefox 161, Firefox ESR 153.8, Thunderbird 161, and Thunderbird 153.8.

Affected products:
- Firefox (< 161)
- Firefox ESR (< 153.8)
- Thunderbird (< 161)
- Thunderbird (< 153.8)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-135573

## CVE-2026-135609

A frame poisoning vulnerability exists in the DOM implementation of Mozilla Firefox and Thunderbird, potentially allowing for cross-site scripting or other DOM-based manipulation. The issue was addressed in Firefox 161, Firefox ESR 153.8, Thunderbird 161, and Thunderbird 153.8.

Affected products:
- Firefox (< 161)
- Firefox ESR (< 153.8)
- Thunderbird (< 161)
- Thunderbird (< 153.8)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-135609

## CVE-2026-135613

A mitigation bypass vulnerability exists within the WebExtensions component of Mozilla Firefox ESR and Thunderbird, potentially allowing for security control circumvention. The vulnerability was addressed in versions 153.8.

Affected products:
- Firefox ESR (< 153.8)
- Thunderbird (< 153.8)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-135613

## CVE-2026-135612

A privilege escalation vulnerability exists in the Messaging System component of Mozilla Firefox ESR and Thunderbird, potentially allowing a local attacker to elevate privileges. The issue was addressed in versions 153.8.

Affected products:
- Firefox ESR (< 153.8)
- Thunderbird (< 153.8)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-135612

## CVE-2026-135599

A use-after-free vulnerability exists in the Widget: Gtk component of Mozilla Firefox and Thunderbird versions prior to 161, which could allow a remote attacker to trigger a sandbox escape.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-135599
