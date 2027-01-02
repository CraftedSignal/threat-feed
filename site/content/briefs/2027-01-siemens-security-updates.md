---
brief_id: brief-2027-01-siemens-security-updates
event_id: brief-2027-01-siemens-security-updates
revision: 1
activity_at: "2027-01-02T07:08:28Z"
title: Siemens Security Updates - January 2027
slug: 2027-01-siemens-security-updates
description: Roundup of Siemens security advisories published in January 2027.
date: "2027-01-02T07:08:28Z"
lastmod: "2027-01-02T07:08:28Z"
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
cves:
  - id: CVE-2023-29053
    product: JT Open (< V11.3.2.0)
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2023-29053
updates:
  - at: "2027-01-02T07:08:28Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2023-29053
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
