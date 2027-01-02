---
brief_id: brief-2027-01-adobe-security-updates
event_id: brief-2027-01-adobe-security-updates
revision: 3
activity_at: "2027-01-02T07:14:04Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:07:05Z"
    checksum: sha256:b5627345c22e25c3203c27c05443197f32ad8381e4ff2c81cafe63fb5edbabc8
    summary: added CVE-2026-132886, CVE-2026-133508
    changed_fields:
      - content
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-132886
      - https://nvd.nist.gov/vuln/detail/CVE-2026-133508
  - revision: 3
    at: "2027-01-02T07:14:04Z"
    checksum: sha256:74df6adc56208a3a1cfccf90970e49a13258abf50077b155f2c42e24e1cd6857
    summary: added CVE-2026-132886, CVE-2026-133508
    changed_fields:
      - content
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-132886
      - https://nvd.nist.gov/vuln/detail/CVE-2026-133508
title: Adobe Security Updates - January 2027
slug: 2027-01-adobe-security-updates
description: Roundup of Adobe security advisories published in January 2027.
date: "2027-01-02T06:51:04Z"
lastmod: "2027-01-02T07:06:07Z"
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
cve_verification:
  CVE-2026-121277:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:05:38.520202764Z
  CVE-2026-121279:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:05:39.499892019Z
  CVE-2026-132886:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:06:04.021311834Z
  CVE-2026-133508:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:06:07.432050421Z
  CVE-2026-133509:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:05:59.216555979Z
cves:
  - id: CVE-2026-121277
    product: Acrobat for Edge
    cvss: 8.8
    epss: 0.01793
    kev_status: "false"
  - id: CVE-2026-121279
    cvss: 8.8
    epss: 0.01793
    kev_status: "false"
  - id: CVE-2026-133509
    cvss: 8.8
    epss: 0.01569
    kev_status: "false"
  - id: CVE-2026-132886
    cvss: 8.8
    epss: 0.01793
    kev_status: "false"
  - id: CVE-2026-133508
    cvss: 8.8
    epss: 0.01569
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-133508
updates:
  - at: "2027-01-02T06:51:04Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-121277
  - at: "2027-01-02T07:05:39Z"
    level: L2
    summary: added CVE-2026-121279, CVE-2026-133509
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-121279
      - https://nvd.nist.gov/vuln/detail/CVE-2026-133509
  - at: "2027-01-02T07:06:04Z"
    level: L2
    summary: added CVE-2026-132886, CVE-2026-133508
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-132886
      - https://nvd.nist.gov/vuln/detail/CVE-2026-133508
---

## Overview

This roundup covers 5 Adobe security vulnerabilities. All have a CVSS base score of 8.8. None are reported as actively exploited at the time of release. The issues affect Acrobat for Edge.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-121277](#cve-2026-121277) | Acrobat for Edge | High | 8.8 | 1.79% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-121277) (authoritative) |
| [CVE-2026-121279](#cve-2026-121279) | n/a | High | 8.8 | 1.79% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-121279) (authoritative) |
| [CVE-2026-133509](#cve-2026-133509) | n/a | High | 8.8 | 1.57% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-133509) (authoritative) |
| [CVE-2026-132886](#cve-2026-132886) | n/a | High | 8.8 | 1.79% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-132886) (authoritative) |
| [CVE-2026-133508](#cve-2026-133508) | n/a | High | 8.8 | 1.57% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-133508) (authoritative) |


## Recommendation

Review affected products and apply Adobe's January 2027 security updates.

## CVE-2026-121277

Acrobat for Edge contains a use-after-free vulnerability that allows arbitrary code execution in the context of the current user when a victim opens a malicious file, requiring user interaction.

Affected products:
- Acrobat for Edge

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-121277

## CVE-2026-121279

Adobe Acrobat for Edge contains a use-after-free vulnerability that allows arbitrary code execution in the context of the current user when a victim opens a malicious file, requiring user interaction.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-121279

## CVE-2026-133509

Adobe Acrobat for Edge is affected by an out-of-bounds write vulnerability that allows arbitrary code execution in the context of the current user when a victim opens a malicious file.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-133509

## CVE-2026-132886

Acrobat for Edge is affected by a use-after-free vulnerability that allows arbitrary code execution in the current user's context when a user opens a malicious file.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-132886

## CVE-2026-133508

Adobe Acrobat for Edge is affected by an out-of-bounds write vulnerability (CVE-2026-133508) that can lead to arbitrary code execution in the context of the current user. Exploitation requires user interaction via opening a malicious file.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-133508
