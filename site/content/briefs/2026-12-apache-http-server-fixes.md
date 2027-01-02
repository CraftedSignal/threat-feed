---
brief_id: brief-2026-12-09-apache-http-server-fixes
event_id: brief-2026-12-09-apache-http-server-fixes
revision: 1
activity_at: "2026-12-09T20:36:45Z"
title: 'Apache HTTP Server: 14 Security Vulnerabilities Addressed in 2.4.72'
slug: 2026-12-apache-http-server-fixes
description: Apache HTTP Server 2.4.72 resolves 14 security vulnerabilities, including one critical-severity issue.
date: "2026-12-09T20:36:45Z"
lastmod: "2027-01-02T02:50:46Z"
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
    checked_at: 2027-01-02T02:50:46.057344398Z
  CVE-2026-130807:
    status: verified
    source: nvd
    checked_at: 2027-01-02T02:50:46.274068235Z
  CVE-2026-137827:
    status: verified
    source: nvd
    checked_at: 2027-01-02T02:50:46.498016901Z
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
updates:
  - at: "2027-01-02T02:50:46Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=841F0AE0-5C72-5022-B0EC-7BD806FDDA5D&utm_source=rss&utm_medium=rss
---

## Overview
Apache HTTP Server 2.4.72 has been released to address 14 security vulnerabilities. The release contains one critical, four important, four moderate, and five low severity security issues.

### Documented Vulnerabilities
- CVE-2026-137827 (Critical): RCE in mod_http2 via host name lookups.
- CVE-2026-121991 (Important): Use-after-free in mod_ssl affecting ssl_callback_SSLVerify with per-directory SSLVerifyClient.
- CVE-2026-130807 (Important): Use-after-free in mod_ssl connection handling.

## Recommendation
Users are recommended to upgrade to version 2.4.72 or later to apply these fixes.
