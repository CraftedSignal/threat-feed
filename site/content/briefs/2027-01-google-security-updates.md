---
brief_id: brief-2027-01-google-security-updates
event_id: brief-2027-01-google-security-updates
revision: 1
activity_at: "2027-01-02T02:34:13Z"
title: Google Security Updates - January 2027
slug: 2027-01-google-security-updates
description: Roundup of Google security advisories published in January 2027.
date: "2027-01-02T02:34:13Z"
lastmod: "2027-01-02T02:34:13Z"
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
  - id: CVE-2026-148060
    product: Chrome (< 159.0.8154.58)
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-148060
updates:
  - at: "2027-01-02T02:34:13Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-148060
---

## Overview

This roundup covers 1 Google security vulnerabilities. None are reported as actively exploited at the time of release. The issues affect Chrome.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-148060](#cve-2026-148060) | Chrome (< 159.0.8154.58) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-148060) (authoritative) |


## Recommendation

Review affected products and apply Google's January 2027 security updates.

## CVE-2026-148060

A type confusion vulnerability exists in the V8 engine of Google Chrome prior to version 159.0.8154.58, which allows a remote attacker to execute arbitrary code inside the sandbox via a crafted Chrome extension combined with social engineering.

Affected products:
- Chrome (< 159.0.8154.58)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-148060
