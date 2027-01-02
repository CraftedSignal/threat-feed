---
brief_id: brief-2026-12-09-apache-http-server-fixes
event_id: brief-2026-12-09-apache-http-server-fixes
revision: 2
activity_at: "2027-01-02T12:26:21Z"
revision_history:
  - revision: 2
    at: "2027-01-02T12:26:21Z"
    checksum: sha256:d0095530d6eb788a0f0b897644da4767b7d9378516eeef2dbb580f53e0a4e1e9
    summary: new product
    changed_fields:
      - affected_products
      - cve_verification
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-130807
title: 'Apache HTTP Server: 14 Security Vulnerabilities Addressed in 2.4.72'
slug: 2026-12-apache-http-server-fixes
description: Apache HTTP Server 2.4.72 resolves 14 security vulnerabilities, including one critical-severity issue.
date: "2026-12-09T20:36:45Z"
lastmod: "2027-01-02T12:25:52Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=841F0AE0-5C72-5022-B0EC-7BD806FDDA5D&utm_source=rss&utm_medium=rss
vendors:
  - Apache
products:
  - Apache HTTP Server
  - HTTP Server
product_versions:
  - product: Apache HTTP Server
    range: before 2.4.72
cve_verification:
  CVE-2026-121991:
    status: verified
    source: nvd
    checked_at: 2027-01-02T12:25:51.847540727Z
  CVE-2026-130807:
    status: verified
    source: nvd
    checked_at: 2027-01-02T12:25:52.105411824Z
  CVE-2026-137827:
    status: verified
    source: nvd
    checked_at: 2027-01-02T12:25:52.378281989Z
cves:
  - id: CVE-2026-121991
    cvss: 5.3
    epss: 0.00931
    kev_status: "false"
  - id: CVE-2026-130807
    cvss: 9.8
    epss: 0.01509
    kev_status: "false"
  - id: CVE-2026-137827
    cvss: 9.8
    epss: 0.0294
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1073
  - https://sploitus.com/exploit?id=841F0AE0-5C72-5022-B0EC-7BD806FDDA5D&utm_source=rss&utm_medium=rss
  - https://nvd.nist.gov/vuln/detail/CVE-2026-121991
  - https://nvd.nist.gov/vuln/detail/CVE-2026-130807
updates:
  - at: "2027-01-02T02:50:46Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=841F0AE0-5C72-5022-B0EC-7BD806FDDA5D&utm_source=rss&utm_medium=rss
  - at: "2027-01-02T12:25:52Z"
    level: L1
    summary: new product
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-130807
---

## Overview
Apache HTTP Server 2.4.72 has been released to address 14 security vulnerabilities. The release contains one critical, four important, four moderate, and five low severity security issues.

### Documented Vulnerabilities
- CVE-2026-137827 (Critical): RCE in mod_http2 via host name lookups.
- CVE-2026-121991 (Important): Use-after-free in mod_ssl affecting ssl_callback_SSLVerify with per-directory SSLVerifyClient.
- CVE-2026-130807 (Important): Use-after-free in mod_ssl connection handling.

## Recommendation
Users are recommended to upgrade to version 2.4.72 or later to apply these fixes.
