---
brief_id: brief-2027-01-microsoft-security-updates
event_id: brief-2027-01-microsoft-security-updates
revision: 3
activity_at: "2027-01-02T07:31:50Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:27:17Z"
    checksum: sha256:db46675222de3fa630c6b8c7929ef5118e9cbfadf8c46110b1f576605eefa135
    summary: added CVE-2026-70338, CVE-2026-83797
    changed_fields:
      - content
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-70338
      - https://nvd.nist.gov/vuln/detail/CVE-2026-83797
  - revision: 3
    at: "2027-01-02T07:31:50Z"
    checksum: sha256:8ae143163b5995bc1362dd4c60d553092574e412605d970df58e0ff3d2c0683b
    summary: added CVE-2026-70338, CVE-2026-83797
    changed_fields:
      - content
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-70338
      - https://nvd.nist.gov/vuln/detail/CVE-2026-83797
title: Microsoft Security Updates - January 2027
slug: 2027-01-microsoft-security-updates
description: Roundup of Microsoft security advisories published in January 2027.
date: "2027-01-02T05:58:23Z"
lastmod: "2027-01-02T07:26:24Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:microsoft:365_apps:-:*:*:*:enterprise:*:x64:*
  - cpe:2.3:a:microsoft:365_apps:-:*:*:*:enterprise:*:x86:*
  - cpe:2.3:a:microsoft:excel:2016:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:excel:2016:*:*:*:*:*:x86:*
  - cpe:2.3:a:microsoft:microsoft_365:-:*:*:*:*:macos:*:*
  - cpe:2.3:a:microsoft:office_2016:-:*:*:*:-:*:x64:*
  - cpe:2.3:a:microsoft:office_2016:-:*:*:*:-:*:x86:*
  - cpe:2.3:a:microsoft:office_2019:-:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:office_2019:-:*:*:*:*:*:x86:*
  - cpe:2.3:a:microsoft:office_2021:-:*:*:*:ltsc:-:x64:*
  - cpe:2.3:a:microsoft:office_2021:-:*:*:*:ltsc:-:x86:*
  - cpe:2.3:a:microsoft:office_2021:-:*:*:*:ltsc:macos:-:*
  - cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:-:x64:*
  - cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:-:x86:*
  - cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:macos:-:*
  - cpe:2.3:a:microsoft:office_online_server:*:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:powershell:*:*:*:*:*:*:*:*
tags:
  - roundup
vendors:
  - Microsoft
cve_verification:
  CVE-2026-70338:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:26:11.34326399Z
  CVE-2026-81956:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:26:11.612937036Z
  CVE-2026-83797:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T07:26:24.162544326Z
cves:
  - id: CVE-2026-81956
    product: 365 Apps
    cvss: 7.8
    epss: 0.00441
    kev_status: "false"
  - id: CVE-2026-70338
    cvss: 7.8
    epss: 0.00353
    kev_status: "false"
  - id: CVE-2026-83797
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-83797
updates:
  - at: "2027-01-02T05:58:23Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-81956
  - at: "2027-01-02T07:26:11Z"
    level: L2
    summary: added CVE-2026-70338, CVE-2026-83797
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-70338
      - https://nvd.nist.gov/vuln/detail/CVE-2026-83797
---

## Overview

This roundup covers 3 Microsoft security vulnerabilities. All have a CVSS base score of 7.8. None are reported as actively exploited at the time of release. The issues affect 365 Apps.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-81956](#cve-2026-81956) | 365 Apps | High | 7.8 | 0.44% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-81956) (authoritative) |
| [CVE-2026-70338](#cve-2026-70338) | n/a | High | 7.8 | 0.35% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-70338) (authoritative) |
| [CVE-2026-83797](#cve-2026-83797) | n/a |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-83797) (authoritative) |


## Recommendation

Review affected products and apply Microsoft's January 2027 security updates.

## CVE-2026-81956

An out-of-bounds read vulnerability in Microsoft Office Excel allows an unauthorized attacker to achieve local code execution, typically triggered when a user opens a specially crafted malicious file.

Affected products:
- 365 Apps
- Excel
- Office
- Office Online Server

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-81956

## CVE-2026-70338

An improper control of generation of code ('code injection') vulnerability in Microsoft PowerShell allows an unauthorized attacker to bypass a security feature locally.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-70338

## CVE-2026-83797

An out-of-bounds read vulnerability exists in the Windows Partition Management Driver affecting multiple versions of Windows 10, Windows 11, and Windows Server. An unauthorized attacker can leverage this flaw to elevate privileges over a network.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-83797
