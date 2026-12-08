---
brief_id: brief-2026-12-sap-security-updates
event_id: brief-2026-12-sap-security-updates
revision: 1
activity_at: "2026-12-08T03:58:13Z"
title: SAP Security Updates - December 2026
slug: 2026-12-sap-security-updates
description: Roundup of SAP security advisories published in December 2026.
date: "2026-12-08T03:58:13Z"
lastmod: "2026-12-08T03:58:18Z"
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
  - SAP
cve_verification:
  CVE-2026-120161:
    status: verified
    source: nvd
    checked_at: 2026-12-08T03:58:15.416233561Z
  CVE-2026-120166:
    status: verified
    source: nvd
    checked_at: 2026-12-08T03:58:16.027957459Z
  CVE-2026-120171:
    status: verified
    source: nvd
    checked_at: 2026-12-08T03:58:17.42280067Z
  CVE-2026-120172:
    status: verified
    source: nvd
    checked_at: 2026-12-08T03:58:18.864333739Z
cves:
  - id: CVE-2026-120161
    product: Web Dispatcher
    cvss: 9
    kev_status: "false"
  - id: CVE-2026-120166
    product: SAP Cloud SDK for JavaScript
    cvss: 9.6
    kev_status: "false"
  - id: CVE-2026-120171
    product: Commerce Cloud
    cvss: 10
    kev_status: "false"
  - id: CVE-2026-120172
    cvss: 9.1
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-120172
updates:
  - at: "2026-12-08T03:58:13Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120161
  - at: "2026-12-08T03:58:16Z"
    level: L2
    summary: added CVE-2026-120166, CVE-2026-120171, CVE-2026-120172
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120166
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120171
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120172
---

## Overview

This roundup covers 3 SAP security vulnerabilities. CVSS base scores range from 9.0 to 10.0. None are reported as actively exploited at the time of release. The issues affect Commerce Cloud, SAP Cloud SDK for JavaScript, Web Dispatcher.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-120161](#cve-2026-120161) | Web Dispatcher | Critical | 9.0 |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-120161) (authoritative) |
| [CVE-2026-120166](#cve-2026-120166) | SAP Cloud SDK for JavaScript | Critical | 9.6 |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-120166) (authoritative) |
| [CVE-2026-120171](#cve-2026-120171) | Commerce Cloud | Critical | 10.0 |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-120171) (authoritative) |


## Recommendation

Review affected products and apply SAP's December 2026 security updates.

## CVE-2026-120161

SAP Web Dispatcher is vulnerable to a memory corruption flaw within its Extended Passport Protocol (EPP) processing library. An unauthenticated remote attacker can trigger this vulnerability by sending a crafted network request with a malformed EPP header under specific, undocumented configuration conditions, potentially leading to a denial-of-service or remote code execution scenario.

Affected products:
- Web Dispatcher

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-120161

## CVE-2026-120166

The SAP Cloud SDK for JavaScript OpenAPI Generator is vulnerable to code injection because the 'operation.pathPattern' value is not properly escaped before being interpolated into generated JavaScript code. An attacker can supply a crafted OpenAPI specification to achieve arbitrary JavaScript execution, which can lead to OS command injection, credential theft, and unauthorized file access.

Affected products:
- SAP Cloud SDK for JavaScript

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-120166

## CVE-2026-120171

SAP Commerce Cloud contains a configuration vulnerability that allows unauthenticated, remote attackers to access internal components. Successful exploitation enables unauthorized operations and content modification, posing a critical risk to the confidentiality, integrity, and availability of the application.

Affected products:
- Commerce Cloud

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-120171
