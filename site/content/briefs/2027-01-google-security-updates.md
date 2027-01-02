---
brief_id: brief-2027-01-google-security-updates
event_id: brief-2027-01-google-security-updates
revision: 3
activity_at: "2027-01-02T02:55:33Z"
revision_history:
  - revision: 2
    at: "2027-01-02T02:51:16Z"
    checksum: sha256:59bedb35f2e2850333d6cd3626455e2dacfd3c52ce3e02b6e87a4cf79db03f8e
    summary: added CVE-2026-141708
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-141708
  - revision: 3
    at: "2027-01-02T02:55:33Z"
    checksum: sha256:f104e3c3c25f7843f76b986dbf14a81b19fadb9efb67fa9bcea5202211e9dd16
    summary: added CVE-2026-141708
    changed_fields:
      - content
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-141708
title: Google Security Updates - January 2027
slug: 2027-01-google-security-updates
description: Roundup of Google security advisories published in January 2027.
date: "2027-01-02T02:34:13Z"
lastmod: "2027-01-02T02:50:45Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*
tags:
  - roundup
vendors:
  - Google
cve_verification:
  CVE-2026-141708:
    status: verified
    source: nvd
    checked_at: 2027-01-02T02:50:45.421512718Z
  CVE-2026-148060:
    status: verified
    source: nvd
    checked_at: 2027-01-02T02:50:45.765240143Z
cves:
  - id: CVE-2026-148060
    product: Chrome (< 159.0.8154.58)
    cvss: 8.8
    epss: 0.00747
    kev_status: "false"
  - id: CVE-2026-141708
    cvss: 8.8
    epss: 0.00734
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-141708
updates:
  - at: "2027-01-02T02:34:13Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-148060
  - at: "2027-01-02T02:50:45Z"
    level: L2
    summary: added CVE-2026-141708
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-141708
---

## Overview

This roundup covers 2 Google security vulnerabilities. All have a CVSS base score of 8.8. None are reported as actively exploited at the time of release. The issues affect Chrome.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-148060](#cve-2026-148060) | Chrome (< 159.0.8154.58) | High | 8.8 | 0.75% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-148060) (authoritative) |
| [CVE-2026-141708](#cve-2026-141708) | n/a | High | 8.8 | 0.73% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-141708) (authoritative) |


## Recommendation

Review affected products and apply Google's January 2027 security updates.

## CVE-2026-148060

A type confusion vulnerability exists in the V8 engine of Google Chrome prior to version 159.0.8154.58, which allows a remote attacker to execute arbitrary code inside the sandbox via a crafted Chrome extension combined with social engineering.

Affected products:
- Chrome (< 159.0.8154.58)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-148060

## CVE-2026-141708

Google Chrome prior to version 158.0.8127.107 contains a use-after-free vulnerability in the Encrypted component. A remote attacker can exploit this flaw by tricking a user into opening a crafted HTML page, leading to arbitrary code execution inside the sandbox.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-141708
