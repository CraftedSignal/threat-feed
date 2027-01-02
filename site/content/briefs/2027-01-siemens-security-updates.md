---
brief_id: brief-2027-01-siemens-security-updates
event_id: brief-2027-01-siemens-security-updates
revision: 2
activity_at: "2027-01-02T08:09:41Z"
revision_history:
  - revision: 2
    at: "2027-01-02T08:09:41Z"
    checksum: sha256:ea4f2df53eb494ce97bf356cd22eaace63f78a2f5c91c4caa67c6839f3905fd1
    summary: added CVE-2026-68774
    changed_fields:
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-68774
title: Siemens Security Updates - January 2027
slug: 2027-01-siemens-security-updates
description: Roundup of Siemens security advisories published in January 2027.
date: "2027-01-02T07:08:28Z"
lastmod: "2027-01-02T08:08:22Z"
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
  CVE-2023-29053:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T08:08:12.393329464Z
  CVE-2026-68774:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T08:08:22.477172761Z
cves:
  - id: CVE-2023-29053
    product: JT Open (< V11.3.2.0)
    kev_status: "false"
  - id: CVE-2026-68774
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-68774
updates:
  - at: "2027-01-02T07:08:28Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2023-29053
  - at: "2027-01-02T08:08:22Z"
    level: L2
    summary: added CVE-2026-68774
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-68774
---

## Overview

This roundup covers 1 Siemens security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect JT Open.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2023-29053](#cve-2023-29053) | JT Open (< V11.3.2.0) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-29053) (authoritative) |


## Recommendation

Review affected products and apply Siemens's January 2027 security updates.

## CVE-2023-29053

A vulnerability in Siemens JT Open and JT Utilities involves an out-of-bounds read past the end of an allocated structure when parsing specially crafted JT files, which could allow an attacker to execute code in the context of the current process.

Affected products:
- JT Open (< V11.3.2.0)
- JT Utilities (< V13.3.0.0)

Source: https://nvd.nist.gov/vuln/detail/CVE-2023-29053
