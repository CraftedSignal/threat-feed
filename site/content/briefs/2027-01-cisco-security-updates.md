---
brief_id: brief-2027-01-cisco-security-updates
event_id: brief-2027-01-cisco-security-updates
revision: 3
activity_at: "2027-01-02T06:16:00Z"
revision_history:
  - revision: 2
    at: "2027-01-02T06:12:36Z"
    checksum: sha256:884d36a6e27920e120d34c129e5bf73828a5738b7f623f557d88c2621165f8e8
    summary: added CVE-2026-76516
    changed_fields:
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-76516
  - revision: 3
    at: "2027-01-02T06:16:00Z"
    checksum: sha256:638386b2b651eea4eb62ae4c26a8433b12355211c80bd2629de98c148b78d999
    summary: added CVE-2026-76516
    changed_fields:
      - content
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-76516
title: Cisco Security Updates - January 2027
slug: 2027-01-cisco-security-updates
description: Roundup of Cisco security advisories published in January 2027.
date: "2027-01-02T03:10:14Z"
lastmod: "2027-01-02T06:10:55Z"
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
  - Cisco
cve_verification:
  CVE-2026-76415:
    status: verified
    source: nvd
    checked_at: 2027-01-02T06:10:54.688735457Z
  CVE-2026-76516:
    status: verified
    source: nvd
    checked_at: 2027-01-02T06:10:54.945386823Z
cves:
  - id: CVE-2026-76415
    product: ClamAV
    cvss: 7.5
    epss: 0.00645
    kev_status: "false"
  - id: CVE-2026-76516
    cvss: 7.5
    epss: 0.00447
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-76516
updates:
  - at: "2027-01-02T03:10:14Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-76415
  - at: "2027-01-02T06:10:55Z"
    level: L2
    summary: added CVE-2026-76516
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-76516
---

## Overview

This roundup covers 2 Cisco security vulnerabilities. All have a CVSS base score of 7.5. None are reported as actively exploited at the time of release. The issues affect ClamAV.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-76415](#cve-2026-76415) | ClamAV | High | 7.5 | 0.65% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-76415) (authoritative) |
| [CVE-2026-76516](#cve-2026-76516) | n/a | High | 7.5 | 0.45% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-76516) (authoritative) |


## Recommendation

Review affected products and apply Cisco's January 2027 security updates.

## CVE-2026-76415

A vulnerability in the Yoda'a Crytper (yC) Portable Executable (PE) unpacker of ClamAV could allow an unauthenticated, remote attacker to cause a denial of service condition by supplying a malicious PE file lacking proper error checking for negative values.

Affected products:
- ClamAV

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-76415

## CVE-2026-76516

A vulnerability exists in the eXtensible ARchive (XAR) GZIP file parser for ClamAV that could allow an unauthenticated, remote attacker to exceed the configured MaxFileSize and cause a denial of service (DoS) condition by sending a crafted XAR GZIP file.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-76516
