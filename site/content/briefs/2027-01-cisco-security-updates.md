---
brief_id: brief-2027-01-cisco-security-updates
event_id: brief-2027-01-cisco-security-updates
revision: 1
activity_at: "2027-01-02T03:10:14Z"
title: Cisco Security Updates - January 2027
slug: 2027-01-cisco-security-updates
description: Roundup of Cisco security advisories published in January 2027.
date: "2027-01-02T03:10:14Z"
lastmod: "2027-01-02T03:10:14Z"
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
cves:
  - id: CVE-2026-76415
    product: ClamAV
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-76415
updates:
  - at: "2027-01-02T03:10:14Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-76415
---

## Overview

This roundup covers 1 Cisco security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect ClamAV.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-76415](#cve-2026-76415) | ClamAV |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-76415) (authoritative) |


## Recommendation

Review affected products and apply Cisco's January 2027 security updates.

## CVE-2026-76415

A vulnerability in the Yoda'a Crytper (yC) Portable Executable (PE) unpacker of ClamAV could allow an unauthenticated, remote attacker to cause a denial of service condition by supplying a malicious PE file lacking proper error checking for negative values.

Affected products:
- ClamAV

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-76415
